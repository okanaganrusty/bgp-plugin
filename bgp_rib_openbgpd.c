#include <bgp/bgp_rib.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>

bgp_rib_main_t bgp_rib_main;

/* AFI/SAFI mapping table */
static const struct
{
  u16 afi;
  u8 safi;
  bgp_aid_t aid;
  char *name;
} bgp_aid_map[] = {
  { 0, 0, BGP_AID_UNSPEC, "unspec" },
  { BGP_AFI_IPV4, BGP_SAFI_UNICAST, BGP_AID_IPV4_UNICAST, "IPv4 unicast" },
  { BGP_AFI_IPV6, BGP_SAFI_UNICAST, BGP_AID_IPV6_UNICAST, "IPv6 unicast" },
  { BGP_AFI_IPV4, BGP_SAFI_MPLS_VPN, BGP_AID_IPV4_VPN, "IPv4 VPN" },
  { BGP_AFI_IPV6, BGP_SAFI_MPLS_VPN, BGP_AID_IPV6_VPN, "IPv6 VPN" },
  { BGP_AFI_L2VPN, BGP_SAFI_EVPN, BGP_AID_L2VPN_EVPN, "L2VPN EVPN" },
  { BGP_AFI_IPV4, BGP_SAFI_FLOWSPEC, BGP_AID_IPV4_FLOWSPEC, "IPv4 Flowspec" },
  { BGP_AFI_IPV6, BGP_SAFI_FLOWSPEC, BGP_AID_IPV6_FLOWSPEC, "IPv6 Flowspec" },
};

/* Convert AFI/SAFI to AID */
int
bgp_afi2aid (u16 afi, u8 safi, bgp_aid_t *aid)
{
  int i;
  for (i = 0; i < ARRAY_LEN (bgp_aid_map); i++)
    {
      if (bgp_aid_map[i].afi == afi && bgp_aid_map[i].safi == safi)
        {
          *aid = bgp_aid_map[i].aid;
          return 0;
        }
    }
  return -1;
}

/* Convert AID to AFI/SAFI */
int
bgp_aid2afi (bgp_aid_t aid, u16 *afi, u8 *safi)
{
  if (aid >= 0 && aid < ARRAY_LEN (bgp_aid_map))
    {
      *afi = bgp_aid_map[aid].afi;
      *safi = bgp_aid_map[aid].safi;
      return 0;
    }
  return -1;
}

/* RIB Tree comparison function - reserved for future use */
static int __attribute__((unused))
bgp_rib_entry_compare (const void *a, const void *b)
{
  const bgp_rib_entry_t *ra = a;
  const bgp_rib_entry_t *rb = b;
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_pt_entry_t *pta, *ptb;

  pta = pool_elt_at_index (brm->pt_entry_pool, ra->pt_entry_index);
  ptb = pool_elt_at_index (brm->pt_entry_pool, rb->pt_entry_index);

  /* Compare by AID first */
  if (pta->aid != ptb->aid)
    return (int) pta->aid - (int) ptb->aid;

  /* Compare by prefix length */
  if (pta->prefixlen != ptb->prefixlen)
    return (int) pta->prefixlen - (int) ptb->prefixlen;

  /* Compare address based on AID */
  switch (pta->aid)
    {
    case BGP_AID_IPV4_UNICAST:
    case BGP_AID_IPV4_VPN:
    case BGP_AID_IPV4_FLOWSPEC:
      return memcmp (&pta->addr.v4, &ptb->addr.v4, sizeof (ip4_address_t));

    case BGP_AID_IPV6_UNICAST:
    case BGP_AID_IPV6_VPN:
    case BGP_AID_IPV6_FLOWSPEC:
      return memcmp (&pta->addr.v6, &ptb->addr.v6, sizeof (ip6_address_t));

    case BGP_AID_L2VPN_EVPN:
      /* Compare EVPN addresses */
      {
        int cmp;
        /* Compare RD first */
        if (pta->addr.route_distinguisher != ptb->addr.route_distinguisher)
          return pta->addr.route_distinguisher < ptb->addr.route_distinguisher ? -1 : 1;

        /* Compare EVPN type */
        if (pta->addr.evpn.type != ptb->addr.evpn.type)
          return (int) pta->addr.evpn.type - (int) ptb->addr.evpn.type;

        /* Compare MAC */
        cmp = memcmp (pta->addr.evpn.mac, ptb->addr.evpn.mac, 6);
        if (cmp != 0)
          return cmp;

        /* Compare IP address if present */
        if (pta->addr.evpn.aid == BGP_AID_IPV4_UNICAST)
          return memcmp (&pta->addr.evpn.v4, &ptb->addr.evpn.v4, sizeof (ip4_address_t));
        else if (pta->addr.evpn.aid == BGP_AID_IPV6_UNICAST)
          return memcmp (&pta->addr.evpn.v6, &ptb->addr.evpn.v6, sizeof (ip6_address_t));

        return 0;
      }

    default:
      return 0;
    }
}

/* Prefix Tree operations */

bgp_pt_entry_t *
bgp_pt_get (bgp_addr_t *addr, u8 prefixlen)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_pt_entry_t *pte;

  /* Search for existing entry */
  pool_foreach (pte, brm->pt_entry_pool)
    {
      if (pte->aid == addr->aid && pte->prefixlen == prefixlen)
        {
          int match = 0;
          switch (addr->aid)
            {
            case BGP_AID_IPV4_UNICAST:
            case BGP_AID_IPV4_VPN:
              match = (pte->addr.v4.as_u32 == addr->v4.as_u32);
              break;
            case BGP_AID_IPV6_UNICAST:
            case BGP_AID_IPV6_VPN:
              match = (pte->addr.v6.as_u64[0] == addr->v6.as_u64[0] &&
                      pte->addr.v6.as_u64[1] == addr->v6.as_u64[1]);
              break;
            case BGP_AID_L2VPN_EVPN:
              match = (memcmp (&pte->addr.evpn, &addr->evpn,
                              sizeof (bgp_evpn_addr_t)) == 0);
              break;
            }
          if (match)
            return pte;
        }
    }

  return NULL;
}

bgp_pt_entry_t *
bgp_pt_add (bgp_addr_t *addr, u8 prefixlen)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_pt_entry_t *pte;

  /* Check if already exists */
  pte = bgp_pt_get (addr, prefixlen);
  if (pte)
    return pte;

  /* Allocate new entry */
  pool_get_zero (brm->pt_entry_pool, pte);

  pte->aid = addr->aid;
  pte->prefixlen = prefixlen;
  pte->refcnt = 0;
  clib_memcpy (&pte->addr, addr, sizeof (bgp_addr_t));

  brm->pt_entry_count++;

  return pte;
}

void
bgp_pt_remove (bgp_pt_entry_t *pte)
{
  bgp_rib_main_t *brm = &bgp_rib_main;

  if (pte->refcnt != 0)
    return;

  vec_free (pte->adjout_list);
  pool_put (brm->pt_entry_pool, pte);
  brm->pt_entry_count--;
}

bgp_pt_entry_t *
bgp_pt_ref (bgp_pt_entry_t *pte)
{
  pte->refcnt++;
  return pte;
}

void
bgp_pt_unref (bgp_pt_entry_t *pte)
{
  if (pte->refcnt > 0)
    {
      pte->refcnt--;
      if (pte->refcnt == 0)
        bgp_pt_remove (pte);
    }
}

/* RIB operations */

u32
bgp_rib_create (u8 *name, u32 fib_table_id, u16 flags)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_rib_t *rib;
  u32 rib_id;

  /* Find free slot */
  for (rib_id = 0; rib_id < vec_len (brm->ribs); rib_id++)
    {
      if (brm->ribs[rib_id] == NULL)
        break;
    }

  /* Extend array if needed */
  if (rib_id >= vec_len (brm->ribs))
    vec_validate_init_empty (brm->ribs, rib_id, NULL);

  /* Allocate RIB */
  rib = clib_mem_alloc (sizeof (bgp_rib_t));
  clib_memset (rib, 0, sizeof (bgp_rib_t));

  rib->name = format (0, "%s", name);
  rib->id = rib_id;
  rib->flags = flags;
  rib->fib_table_id = fib_table_id;

  /* Initialize RB tree */
  rb_tree_init (&rib->rib_tree);

  brm->ribs[rib_id] = rib;
  brm->rib_count++;

  return rib_id;
}

void
bgp_rib_delete (u32 rib_id)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_rib_t *rib;

  if (rib_id >= vec_len (brm->ribs))
    return;

  rib = brm->ribs[rib_id];
  if (!rib)
    return;

  /* Free all RIB entries (implementation needed) */
  /* TODO: Walk tree and free entries */

  vec_free (rib->name);
  vec_free (rib->in_rules);
  vec_free (rib->out_rules);

  rb_tree_free_nodes (&rib->rib_tree);

  clib_mem_free (rib);
  brm->ribs[rib_id] = NULL;
  brm->rib_count--;
}

bgp_rib_t *
bgp_rib_get (u32 rib_id)
{
  bgp_rib_main_t *brm = &bgp_rib_main;

  if (rib_id >= vec_len (brm->ribs))
    return NULL;

  return brm->ribs[rib_id];
}

u32
bgp_rib_find_by_name (u8 *name)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_rib_t *rib;
  u32 i;

  for (i = 0; i < vec_len (brm->ribs); i++)
    {
      rib = brm->ribs[i];
      if (rib && vec_len (rib->name) == vec_len (name) &&
          memcmp (rib->name, name, vec_len (name)) == 0)
        return i;
    }

  return ~0;
}

/* RIB Entry operations */

bgp_rib_entry_t *
bgp_rib_entry_get (u32 rib_id, bgp_pt_entry_t *pte)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_rib_t *rib;
  bgp_rib_entry_t *re, search;

  rib = bgp_rib_get (rib_id);
  if (!rib)
    return NULL;

  /* Create search key */
  clib_memset (&search, 0, sizeof (search));
  search.pt_entry_index = pte - brm->pt_entry_pool;

  /* TODO: Search in RB tree - needs proper key-based implementation */
  /* For now, return NULL - stub implementation */
  re = NULL;

  return re;
}

bgp_rib_entry_t *
bgp_rib_entry_add (u32 rib_id, bgp_pt_entry_t *pte)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_rib_t *rib;
  bgp_rib_entry_t *re;

  rib = bgp_rib_get (rib_id);
  if (!rib)
    return NULL;

  /* Check if already exists */
  re = bgp_rib_entry_get (rib_id, pte);
  if (re)
    return re;

  /* Allocate new entry */
  pool_get_zero (brm->rib_entry_pool, re);

  re->pt_entry_index = pte - brm->pt_entry_pool;
  re->rib_id = rib_id;
  re->prefix_head = ~0;
  re->prefix_tail = ~0;

  /* Reference the prefix entry */
  bgp_pt_ref (pte);

  /* TODO: Insert into RB tree - needs proper key-based implementation */
  /* rb_tree_add (&rib->rib_tree, key); */

  brm->rib_entry_count++;

  return re;
}

void
bgp_rib_entry_remove (bgp_rib_entry_t *re)
{
  bgp_rib_main_t *brm = &bgp_rib_main;
  bgp_rib_t *rib;
  bgp_pt_entry_t *pte;

  /* Check if entry has prefixes */
  if (re->prefix_head != ~0)
    return;  /* Not empty */

  if (re->lock != 0)
    return;  /* Locked */

  rib = bgp_rib_get (re->rib_id);
  if (!rib)
    return;

  /* TODO: Remove from RB tree - needs proper key-based implementation */
  /* rb_tree_del (&rib->rib_tree, key); */

  /* Unref prefix entry */
  pte = pool_elt_at_index (brm->pt_entry_pool, re->pt_entry_index);
  bgp_pt_unref (pte);

  pool_put (brm->rib_entry_pool, re);
  brm->rib_entry_count--;
}

/* Format functions */

u8 *
format_bgp_addr (u8 *s, va_list *args)
{
  bgp_addr_t *addr = va_arg (*args, bgp_addr_t *);

  switch (addr->aid)
    {
    case BGP_AID_IPV4_UNICAST:
    case BGP_AID_IPV4_VPN:
      s = format (s, "%U", format_ip4_address, &addr->v4);
      if (addr->aid == BGP_AID_IPV4_VPN && addr->route_distinguisher)
        s = format (s, " RD:%llu", addr->route_distinguisher);
      break;

    case BGP_AID_IPV6_UNICAST:
    case BGP_AID_IPV6_VPN:
      s = format (s, "%U", format_ip6_address, &addr->v6);
      if (addr->aid == BGP_AID_IPV6_VPN && addr->route_distinguisher)
        s = format (s, " RD:%llu", addr->route_distinguisher);
      break;

    case BGP_AID_L2VPN_EVPN:
      s = format (s, "EVPN[%d]:", addr->evpn.type);
      s = format (s, "MAC:%02x:%02x:%02x:%02x:%02x:%02x",
                  addr->evpn.mac[0], addr->evpn.mac[1], addr->evpn.mac[2],
                  addr->evpn.mac[3], addr->evpn.mac[4], addr->evpn.mac[5]);
      if (addr->evpn.aid == BGP_AID_IPV4_UNICAST)
        s = format (s, " IP:%U", format_ip4_address, &addr->evpn.v4);
      else if (addr->evpn.aid == BGP_AID_IPV6_UNICAST)
        s = format (s, " IP:%U", format_ip6_address, &addr->evpn.v6);
      s = format (s, " RD:%llu", addr->route_distinguisher);
      break;

    default:
      s = format (s, "Unknown AID %d", addr->aid);
    }

  return s;
}

u8 *
format_bgp_prefix (u8 *s, va_list *args)
{
  bgp_pt_entry_t *pte = va_arg (*args, bgp_pt_entry_t *);

  s = format (s, "%U/%d", format_bgp_addr, &pte->addr, pte->prefixlen);

  return s;
}

/* Initialization */

clib_error_t *
bgp_rib_openbgpd_init (vlib_main_t *vm)
{
  bgp_rib_main_t *brm = &bgp_rib_main;

  /* Initialize pools */
  brm->pt_entry_pool = 0;
  brm->rib_entry_pool = 0;
  brm->prefix_pool = 0;
  brm->nexthop_pool = 0;
  brm->aspath_pool = 0;
  brm->community_pool = 0;

  brm->ribs = 0;
  brm->rib_count = 0;

  /* Initialize hash tables */
  clib_bihash_init_24_8 (&brm->pt_hash_v4, "BGP PT IPv4", 1024, 256 << 20);
  clib_bihash_init_24_8 (&brm->pt_hash_v6, "BGP PT IPv6", 1024, 256 << 20);

  /* Initialize RB trees */
  rb_tree_init (&brm->pt_tree);

  /* Register FIB source */
  brm->fib_source = fib_source_allocate ("bgp",
                                         FIB_SOURCE_PRIORITY_HI,
                                         FIB_SOURCE_BH_SIMPLE);

  /* Create default Loc-RIB */
  bgp_rib_create ((u8 *) "Loc-RIB", 0, BGP_RIB_F_LOCAL);

  /* Create Adj-RIB-In */
  bgp_rib_create ((u8 *) "Adj-RIB-In", 0,
                  BGP_RIB_F_NOFIB | BGP_RIB_F_NOEVALUATE);

  return 0;
}

/* Note: OpenBGPD RIB initialization is currently not auto-called */
/* VLIB_INIT_FUNCTION (bgp_rib_openbgpd_init); */
