/**
 * @file
 * @brief BGP RIB (Routing Information Base) Management
 *
 * This module implements BGP RIB functionality including:
 * - Route storage and lookup
 * - Best path selection
 * - FIB synchronization (import routes from VPP FIB)
 * - Route advertisement to peers
 */

#include <bgp/bgp.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_entry_track.h>
#include <vnet/dpo/dpo.h>

/* Generate hash key from prefix and length */
static inline u64
bgp_rib_make_key (ip4_address_t *prefix, u8 prefix_len)
{
  u64 key = (u64) prefix->as_u32;
  key = (key << 8) | prefix_len;
  return key;
}

void
bgp_rib_init (bgp_main_t *bm)
{
  bm->rib_table.prefix_hash = hash_create (0, sizeof (uword));
  bm->rib_table.entries = NULL;
  bm->rib_table.n_routes = 0;
  bm->rib_table.n_best_routes = 0;
  bm->rib_table.n_fib_installed = 0;
  bm->fib_sync_enabled = 0;
  bm->fib_table_id = 0;
  bm->last_fib_sync = 0;

  vlib_log_info (bgp_main.log_class, "BGP RIB initialized");
}

void
bgp_rib_cleanup (bgp_main_t *bm)
{
  bgp_rib_entry_t *entry;

  pool_foreach (entry, bm->rib_table.entries)
    {
      vec_free (entry->as_path);
      vec_free (entry->ecmp_group);
    }

  pool_free (bm->rib_table.entries);
  hash_free (bm->rib_table.prefix_hash);

  bm->rib_table.n_routes = 0;
  bm->rib_table.n_best_routes = 0;
  bm->rib_table.n_fib_installed = 0;

  vlib_log_info (bgp_main.log_class, "BGP RIB cleaned up");
}

bgp_rib_entry_t *
bgp_rib_lookup (ip4_address_t *prefix, u8 prefix_len)
{
  bgp_main_t *bm = &bgp_main;
  u64 key = bgp_rib_make_key (prefix, prefix_len);
  uword *p = hash_get (bm->rib_table.prefix_hash, key);

  if (p)
    return pool_elt_at_index (bm->rib_table.entries, p[0]);

  return NULL;
}

bgp_rib_entry_t *
bgp_rib_add_entry (ip4_address_t *prefix, u8 prefix_len,
                   ip4_address_t *next_hop, u32 local_pref,
                   u8 origin, u32 *as_path, u32 peer_session_index,
                   bgp_rib_source_t source)
{
  bgp_main_t *bm = &bgp_main;
  bgp_rib_entry_t *entry;
  u64 key = bgp_rib_make_key (prefix, prefix_len);
  uword *p = hash_get (bm->rib_table.prefix_hash, key);

  /* Check if entry already exists */
  if (p)
    {
      /* Update existing entry */
      entry = pool_elt_at_index (bm->rib_table.entries, p[0]);

      /* Free old AS path */
      vec_free (entry->as_path);
    }
  else
    {
      /* Create new entry */
      pool_get_aligned (bm->rib_table.entries, entry, CLIB_CACHE_LINE_BYTES);
      clib_memset (entry, 0, sizeof (*entry));

      entry->rib_entry_index = entry - bm->rib_table.entries;
      hash_set (bm->rib_table.prefix_hash, key, entry->rib_entry_index);

      bm->rib_table.n_routes++;
    }

  /* Set entry fields */
  clib_memcpy (&entry->prefix, prefix, sizeof (ip4_address_t));
  entry->prefix_len = prefix_len;
  clib_memcpy (&entry->next_hop, next_hop, sizeof (ip4_address_t));
  entry->local_pref = local_pref;
  entry->origin = origin;
  entry->peer_session_index = peer_session_index;
  entry->source = source;
  entry->flags = BGP_RIB_FLAG_VALID;
  entry->timestamp = vlib_time_now (vlib_get_main ());
  entry->fib_entry_index = ~0;

  /* Copy AS path */
  if (as_path)
    {
      entry->as_path = vec_dup (as_path);
    }
  else
    {
      entry->as_path = NULL;
    }

  vlib_log_info (bgp_main.log_class, "Added RIB entry: %U/%u via %U (source: %U)",
                format_ip4_address, prefix, prefix_len,
                format_ip4_address, next_hop,
                format_bgp_rib_source, source);

  /* Trigger best path selection (FIB install is deferred to main thread) */
  bgp_rib_best_path_selection ();

  return entry;
}

int
bgp_rib_delete_entry (ip4_address_t *prefix, u8 prefix_len)
{
  bgp_main_t *bm = &bgp_main;
  u64 key = bgp_rib_make_key (prefix, prefix_len);
  uword *p = hash_get (bm->rib_table.prefix_hash, key);

  if (!p)
    return -1;

  bgp_rib_entry_t *entry = pool_elt_at_index (bm->rib_table.entries, p[0]);

  /* Remove from FIB if installed */
  if (entry->flags & BGP_RIB_FLAG_FIB_INSTALLED)
    bgp_rib_remove_from_fib (entry);

  /* Free resources */
  vec_free (entry->as_path);
  vec_free (entry->ecmp_group);

  /* Remove from hash */
  hash_unset (bm->rib_table.prefix_hash, key);

  /* Free pool entry */
  pool_put (bm->rib_table.entries, entry);

  bm->rib_table.n_routes--;

  vlib_log_info (bgp_main.log_class, "Deleted RIB entry: %U/%u",
                format_ip4_address, prefix, prefix_len);

  return 0;
}

void
bgp_rib_best_path_selection (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_rib_entry_t *entry;
  u32 n_best = 0;

  /* Simple best path selection algorithm:
   * For now, mark all valid entries as best.
   * Future: Implement RFC 4271 decision process:
   * 1. Highest local preference
   * 2. Shortest AS path
   * 3. Lowest origin (IGP < EGP < Incomplete)
   * 4. Lowest MED
   * 5. eBGP over iBGP
   * 6. Lowest IGP cost to next hop
   * 7. Lowest router ID
   */

  pool_foreach (entry, bm->rib_table.entries)
    {
      if (entry->flags & BGP_RIB_FLAG_VALID)
        {
          entry->flags |= BGP_RIB_FLAG_BEST;
          n_best++;
          /* FIB installation is deferred to bgp_rib_install_best_routes()
           * which must be called from the main thread */
        }
    }

  bm->rib_table.n_best_routes = n_best;

  vlib_log_info (bgp_main.log_class, "Best path selection: %u best routes selected", n_best);
}

/* Install all best routes in FIB (must be called from main thread) */
void
bgp_rib_install_best_routes (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_rib_entry_t *entry;
  u32 n_installed = 0;

  pool_foreach (entry, bm->rib_table.entries)
    {
      if ((entry->flags & BGP_RIB_FLAG_BEST) &&
          !(entry->flags & BGP_RIB_FLAG_FIB_INSTALLED))
        {
          bgp_rib_install_in_fib (entry);
          n_installed++;
        }
    }

  if (n_installed > 0)
    {
      vlib_log_info (bgp_main.log_class,
                    "Installed %u best routes in FIB",
                    n_installed);
    }
}

void
bgp_rib_advertise_to_peers (bgp_rib_entry_t *entry)
{
  bgp_main_t *bm = &bgp_main;
  bgp_session_t *session;

  /* Only advertise best routes */
  if (!(entry->flags & BGP_RIB_FLAG_BEST))
    return;

  /* Mark as advertised */
  entry->flags |= BGP_RIB_FLAG_ADVERTISED;

  /* BGP runs only on thread 0 */
  if (vec_len (bm->wrk) > 0)
    {
      bgp_worker_t *wrk = &bm->wrk[0];
      pool_foreach (session, wrk->session_pool)
        {
          if (session->state == BGP_STATE_ESTABLISHED)
            {
              /* Don't advertise back to the peer we learned it from */
              if (entry->source == BGP_RIB_SOURCE_PEER &&
                  session->session_index == entry->peer_session_index)
                continue;

              bgp_send_rib_update_announce (session, entry);
            }
        }
    }

  vlib_log_info (bgp_main.log_class, "Advertised RIB entry %U/%u to peers",
          format_ip4_address, &entry->prefix, entry->prefix_len);
}

void
bgp_rib_install_in_fib (bgp_rib_entry_t *entry)
{
  bgp_main_t *bm = &bgp_main;
  fib_prefix_t prefix;
  fib_route_path_t *paths = NULL;
  fib_route_path_t path;
  u32 fib_index;

  /* Only install best routes */
  if (!(entry->flags & BGP_RIB_FLAG_BEST))
    return;

  /* Already installed */
  if (entry->flags & BGP_RIB_FLAG_FIB_INSTALLED)
    return;

  /* Build FIB prefix */
  clib_memset (&prefix, 0, sizeof (prefix));
  prefix.fp_proto = FIB_PROTOCOL_IP4;
  prefix.fp_len = entry->prefix_len;
  prefix.fp_addr.ip4.as_u32 = entry->prefix.as_u32;

  /* Build path */
  clib_memset (&path, 0, sizeof (path));
  path.frp_proto = DPO_PROTO_IP4;
  path.frp_addr.ip4.as_u32 = entry->next_hop.as_u32;
  path.frp_sw_if_index = ~0; /* Let FIB resolve */
  path.frp_fib_index = 0;
  path.frp_weight = 1;
  /* Set preference based on peer type: iBGP=20, eBGP=200 */
  bgp_session_t *session = NULL;
  if (entry->peer_session_index != ~0)
    {
      session = bgp_session_get (entry->peer_session_index, 0);
      if (session)
        {
          /* iBGP (same AS) uses 20, eBGP (different AS) uses 200 */
          path.frp_preference = (session->local_as == session->remote_as) ? 20 : 200;
        }
      else
        {
          path.frp_preference = 200; /* Default to eBGP preference if session not found */
        }
    }
  else
    {
      path.frp_preference = 200; /* Local routes default to eBGP preference */
    }
  vec_add1 (paths, path);

  /* Get FIB table index */
  fib_index = fib_table_find (FIB_PROTOCOL_IP4, bm->fib_table_id);
  if (fib_index == ~0)
    {
      vlib_log_err (bgp_main.log_class, "FIB table %u not found", bm->fib_table_id);
      vec_free (paths);
      return;
    }

  /* Add route to FIB */
  fib_table_entry_path_add2 (fib_index, &prefix, FIB_SOURCE_API,
                             FIB_ENTRY_FLAG_NONE, paths);

  entry->flags |= BGP_RIB_FLAG_FIB_INSTALLED;
  bm->rib_table.n_fib_installed++;

  vec_free (paths);

  vlib_log_info (bgp_main.log_class, "Installed RIB entry %U/%u in FIB",
                format_ip4_address, &entry->prefix, entry->prefix_len);
}

void
bgp_rib_remove_from_fib (bgp_rib_entry_t *entry)
{
  bgp_main_t *bm = &bgp_main;
  fib_prefix_t prefix;
  fib_route_path_t *paths = NULL;
  fib_route_path_t path;
  u32 fib_index;

  if (!(entry->flags & BGP_RIB_FLAG_FIB_INSTALLED))
    return;

  /* Build FIB prefix */
  clib_memset (&prefix, 0, sizeof (prefix));
  prefix.fp_proto = FIB_PROTOCOL_IP4;
  prefix.fp_len = entry->prefix_len;
  prefix.fp_addr.ip4.as_u32 = entry->prefix.as_u32;

  /* Build path */
  clib_memset (&path, 0, sizeof (path));
  path.frp_proto = DPO_PROTO_IP4;
  path.frp_addr.ip4.as_u32 = entry->next_hop.as_u32;
  path.frp_sw_if_index = ~0;
  path.frp_fib_index = 0;
  path.frp_weight = 1;
  path.frp_preference = 0;
  vec_add1 (paths, path);

  /* Get FIB table index */
  fib_index = fib_table_find (FIB_PROTOCOL_IP4, bm->fib_table_id);
  if (fib_index != ~0)
    {
      /* Remove route from FIB */
      fib_table_entry_path_remove2 (fib_index, &prefix, FIB_SOURCE_API, paths);
    }

  entry->flags &= ~BGP_RIB_FLAG_FIB_INSTALLED;
  bm->rib_table.n_fib_installed--;

  vec_free (paths);

  vlib_log_info (bgp_main.log_class, "Removed RIB entry %U/%u from FIB",
                format_ip4_address, &entry->prefix, entry->prefix_len);
}

void
bgp_rib_cleanup_peer_routes (u32 peer_session_index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_rib_entry_t *entry;
  u32 n_removed = 0;
  /* Iterate over all RIB entries and clean up routes from this peer */
  pool_foreach (entry, bm->rib_table.entries)
    {
      /* Skip if this entry is not from the peer being cleaned */
      if (entry->source != BGP_RIB_SOURCE_PEER ||
          entry->peer_session_index != peer_session_index)
        continue;

      /* If route is installed in FIB, remove it first */
      if (entry->flags & BGP_RIB_FLAG_FIB_INSTALLED)
        {
          bgp_rib_remove_from_fib (entry);
        }

      /* Mark as invalid since peer is down */
      entry->flags &= ~BGP_RIB_FLAG_VALID;
      entry->flags &= ~BGP_RIB_FLAG_BEST;
      entry->flags &= ~BGP_RIB_FLAG_ADVERTISED;

      n_removed++;
    }

  vlib_log_info (bgp_main.log_class,
                "Removed %u routes from peer session %u (removed from FIB: %u)",
                n_removed, peer_session_index, n_removed);

  /* Now re-run best path selection for all remaining valid routes */
  /* This will potentially find alternative paths from other peers */
  bgp_rib_best_path_selection ();

  /* Log the reselection results */
  vlib_log_info (bgp_main.log_class,
                "Best path re-selection completed: %u routes now best",
                bm->rib_table.n_best_routes);
}

void
bgp_rib_sync_from_fib (void)
{
  bgp_main_t *bm = &bgp_main;
  u32 fib_index;
  u32 n_imported = 0;

  if (!bm->fib_sync_enabled)
    return;

  /* Get FIB table */
  fib_index = fib_table_find (FIB_PROTOCOL_IP4, bm->fib_table_id);
  if (fib_index == ~0)
    {
      vlib_log_warn (bgp_main.log_class, "FIB table %u not found for sync",
                    bm->fib_table_id);
      return;
    }

  /* Walk FIB entries and import into RIB */
  /* This is a simplified version - proper implementation would walk the table */
  /* For now, just log that sync was attempted */

  bm->last_fib_sync = vlib_time_now (vlib_get_main ());

  vlib_log_info (bgp_main.log_class,
                "FIB sync completed: imported %u routes from FIB table %u",
                n_imported, bm->fib_table_id);
}
void
bgp_rib_clear_fib (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_rib_entry_t *entry;
  u32 n_removed = 0;

  /* Iterate through all RIB entries and remove those installed in FIB */
  pool_foreach (entry, bm->rib_table.entries)
    {
      if (entry->flags & BGP_RIB_FLAG_FIB_INSTALLED)
        {
          bgp_rib_remove_from_fib (entry);
          n_removed++;
        }
    }

  if (n_removed > 0)
    {
      vlib_log_info (bgp_main.log_class,
                    "Removed %u BGP routes from FIB",
                    n_removed);
    }
}

u8 *
format_bgp_rib_source (u8 *s, va_list *args)
{
  bgp_rib_source_t source = va_arg (*args, bgp_rib_source_t);

  switch (source)
    {
    case BGP_RIB_SOURCE_PEER:
      return format (s, "peer");
    case BGP_RIB_SOURCE_LOCAL:
      return format (s, "local");
    case BGP_RIB_SOURCE_FIB:
      return format (s, "fib");
    case BGP_RIB_SOURCE_STATIC:
      return format (s, "static");
    default:
      return format (s, "unknown");
    }
}

u8 *
format_bgp_rib_entry (u8 *s, va_list *args)
{
  bgp_rib_entry_t *entry = va_arg (*args, bgp_rib_entry_t *);

  s = format (s, "%U/%u via %U",
             format_ip4_address, &entry->prefix,
             entry->prefix_len,
             format_ip4_address, &entry->next_hop);

  s = format (s, " [source: %U", format_bgp_rib_source, entry->source);

  if (entry->flags & BGP_RIB_FLAG_VALID)
    s = format (s, " valid");
  if (entry->flags & BGP_RIB_FLAG_BEST)
    s = format (s, " best");
  if (entry->flags & BGP_RIB_FLAG_ADVERTISED)
    s = format (s, " advertised");
  if (entry->flags & BGP_RIB_FLAG_FIB_INSTALLED)
    s = format (s, " fib-installed");

  s = format (s, "] LP:%u Origin:%u", entry->local_pref, entry->origin);

  if (entry->as_path)
    {
      s = format (s, " AS-PATH:");
      for (u32 i = 0; i < vec_len (entry->as_path); i++)
        s = format (s, " %u", entry->as_path[i]);
    }

  return s;
}
