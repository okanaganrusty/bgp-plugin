/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/*
 * bgp_auth.c - TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925) of the sessions
 *
 * bgp peer password <addr> <secret>|none
 * bgp peer tcp-ao <addr> send-id <n> recv-id <n> ... secret <text> | del
 *
 * VPP's TCP signs and checks the segments. It has had both options since
 * 865f16555 (27.02); with an older VPP the commands are refused, so a session
 * that should be protected never runs without protection.
 *
 * TCP takes keys by their index in the "app crypto" of our application, and
 * copies them, so they are registered only for the duration of a connect, a
 * listen or a key change.
 *
 * All peers share one listener. It has the keys of every peer, and is replaced
 * when they change. TCP refuses a SYN from a peer with a key that is not
 * signed with it, and accepts unsigned ones from peers without keys.
 *
 * A dynamic neighbor is not a peer yet when its SYN comes, so the listener
 * also has the keys in the settings of each listen range's peer group, for the
 * range less the static peers and more specific ranges in it: these have their
 * own keys, or none (bgp_auth_range_keys).
 *
 * A change of the MD5 key, or between MD5, TCP-AO and none, resets the
 * session. TCP-AO keys are added to and deleted from an established one
 * without a reset: see bgp_auth_live_change.
 */

#include <bgp_evpn/bgp.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>

#if __has_include(<vnet/tcp/tcp_ao.h>)
#include <vnet/session/application_crypto.h>
#define BGP_HAVE_TCP_AUTH 1
#else
#define BGP_HAVE_TCP_AUTH 0
#endif

int
bgp_auth_supported (void)
{
  return BGP_HAVE_TCP_AUTH;
}

static const char *bgp_tcp_key_alg_names[] = {
  [BGP_TCP_KEY_HMAC_SHA_1_96] = "hmac-sha-1-96",
  [BGP_TCP_KEY_AES_128_CMAC_96] = "aes-128-cmac-96",
  [BGP_TCP_KEY_MD5] = "tcp-md5",
};

void
bgp_auth_key_free (bgp_tcp_key_t *k)
{
  vec_zero (k->secret);
  vec_free (k->secret);
}

/* A TCP-AO key as "bgp peer tcp-ao" takes it, without the secret */
u8 *
format_bgp_auth_key (u8 *s, va_list *args)
{
  bgp_tcp_key_t *k = va_arg (*args, bgp_tcp_key_t *);

  return format (s, "send-id %u recv-id %u algorithm %s%s", k->send_id, k->recv_id,
		 bgp_tcp_key_alg_names[k->alg], k->exclude_options ? " exclude-options" : "");
}

static uword
unformat_bgp_tcp_key_alg (unformat_input_t *input, va_list *args)
{
  u8 *alg = va_arg (*args, u8 *);

  for (int i = 0; i < BGP_TCP_KEY_MD5; i++)
    if (unformat (input, bgp_tcp_key_alg_names[i]))
      {
	*alg = i;
	return 1;
      }
  return 0;
}

/* VPP's key has room for BGP_TCP_KEY_MAX_LEN bytes. Frees the key if it does
 * not fit. */
static clib_error_t *
bgp_tcp_key_check_secret (bgp_tcp_key_t *key)
{
  if (vec_len (key->secret) && vec_len (key->secret) <= BGP_TCP_KEY_MAX_LEN)
    return 0;
  bgp_auth_key_free (key);
  return clib_error_return (0, "the secret must have 1 to %u characters", BGP_TCP_KEY_MAX_LEN);
}

/* What follows "password" (key->alg is MD5) or "tcp-ao", without the address */
static clib_error_t *
bgp_tcp_key_parse (unformat_input_t *input, bgp_tcp_key_t *key, u8 *is_add)
{
  u32 send_id = ~0, recv_id = ~0;

  *is_add = 1;
  if (key->alg == BGP_TCP_KEY_MD5)
    {
      if (unformat (input, "none"))
	*is_add = 0;
      else if (!unformat (input, "%v", &key->secret))
	return clib_error_return (0, "<secret> | none");
      return *is_add ? bgp_tcp_key_check_secret (key) : 0;
    }
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "send-id %u", &send_id))
	;
      else if (unformat (input, "recv-id %u", &recv_id))
	;
      else if (unformat (input, "algorithm %U", unformat_bgp_tcp_key_alg, &key->alg))
	;
      else if (unformat (input, "exclude-options"))
	key->exclude_options = 1;
      else if (!key->secret && unformat (input, "secret %v", &key->secret))
	;
      else if (unformat (input, "del"))
	*is_add = 0;
      else
	{
	  bgp_auth_key_free (key);
	  return clib_error_return (0, "unknown input; expected: send-id <n> "
				       "recv-id <n> [algorithm ...] "
				       "[exclude-options] secret <text> | del");
	}
    }
  if (send_id > 255 || recv_id > 255)
    {
      bgp_auth_key_free (key);
      return clib_error_return (0, "send-id and recv-id: 0 to 255");
    }
  key->send_id = send_id;
  key->recv_id = recv_id;
  return *is_add ? bgp_tcp_key_check_secret (key) : 0;
}

void
bgp_auth_peer_free (bgp_peer_config_t *peer)
{
  bgp_tcp_key_t *k;

  vec_foreach (k, peer->tcp_keys)
    bgp_auth_key_free (k);
  vec_free (peer->tcp_keys);
}

#if BGP_HAVE_TCP_AUTH

static void
bgp_auth_prefix_to_vpp (ip46_address_t *prefix, u8 len, u8 is_ip4, bgp_tcp_key_t *k,
			transport_ao_key_t *v)
{
  clib_memset (v, 0, sizeof (*v));
  v->peer = *prefix;
  v->is_ip4 = is_ip4;
  v->peer_len = len;
  v->send_id = k->send_id;
  v->recv_id = k->recv_id;
  v->alg = k->alg == BGP_TCP_KEY_MD5	       ? TRANSPORT_AO_ALG_TCP_MD5 :
	   k->alg == BGP_TCP_KEY_HMAC_SHA_1_96 ? TRANSPORT_AO_ALG_HMAC_SHA1_96 :
						 TRANSPORT_AO_ALG_AES_128_CMAC_96;
  if (k->exclude_options)
    v->flags |= TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS;
  ASSERT (vec_len (k->secret) <= sizeof (v->key)); /* bgp_tcp_key_check_secret */
  v->key_len = vec_len (k->secret);
  clib_memcpy (v->key, k->secret, vec_len (k->secret));
}

static void
bgp_auth_to_vpp (bgp_peer_config_t *peer, bgp_tcp_key_t *k, transport_ao_key_t *v)
{
  u8 is_ip4 = ip46_address_is_ip4 (&peer->remote_addr);

  bgp_auth_prefix_to_vpp (&peer->remote_addr, is_ip4 ? 32 : 128, is_ip4, k, v);
}

int
bgp_auth_is_key_setting (u8 *setting)
{
  return (vec_len (setting) > 9 && !memcmp (setting, "password ", 9)) ||
	 (vec_len (setting) > 7 && !memcmp (setting, "tcp-ao ", 7));
}

/* The keys that the group's settings give to a new member: one after the
 * other, as they are applied */
static bgp_tcp_key_t *
bgp_auth_group_keys (bgp_peer_group_t *g)
{
  bgp_tcp_key_t *keys = 0, *k;
  u8 **l;

  vec_foreach (l, g->settings)
    {
      bgp_tcp_key_t key = { 0 };
      clib_error_t *err;
      unformat_input_t in;
      u8 is_add;

      if (!bgp_auth_is_key_setting (*l))
	continue;
      unformat_init_vector (&in, vec_dup (*l));
      if (unformat (&in, "password"))
	key.alg = BGP_TCP_KEY_MD5;
      else if (unformat (&in, "tcp-ao"))
	key.alg = BGP_TCP_KEY_HMAC_SHA_1_96;
      err = bgp_tcp_key_parse (&in, &key, &is_add);
      unformat_free (&in);
      if (err) /* no member is made with it either */
	{
	  clib_error_free (err);
	  continue;
	}
      vec_foreach (k, keys)
	if (key.alg == BGP_TCP_KEY_MD5 || (k->send_id == key.send_id && k->recv_id == key.recv_id))
	  {
	    bgp_auth_key_free (k);
	    vec_delete (keys, 1, k - keys);
	    break;
	  }
      if (is_add)
	vec_add1 (keys, key);
      else
	bgp_auth_key_free (&key);
    }
  return keys;
}

static void
bgp_auth_keys_free (bgp_tcp_key_t *keys)
{
  bgp_tcp_key_t *k;

  vec_foreach (k, keys)
    bgp_auth_key_free (k);
  vec_free (keys);
}

/* The group's keys gk for part p of listen range r (at first all of it): for
 * the whole of p, or for its halves if a static peer or a more specific range
 * is in it. TCP would take the group's TCP-AO key from these too, and refuse
 * them without a key. */
static void
bgp_auth_range_keys (bgp_listen_range_t *r, bgp_listen_range_t p, bgp_tcp_key_t *gk,
		     transport_ao_key_t **keys)
{
  bgp_main_t *bm = bgp_get_main ();
  u8 max = p.is_ip6 ? 128 : 32, split = 0;
  bgp_peer_config_t *peer;
  transport_ao_key_t *v;
  bgp_listen_range_t *o;
  bgp_tcp_key_t *k;

  vec_foreach (peer, bm->peers)
    if (!peer->dynamic && bgp_listen_range_has (&p, &peer->remote_addr))
      {
	if (p.len == max)
	  return;
	split = 1;
      }
  vec_foreach (o, bm->listen_ranges)
    if (o->len > r->len && o->len >= p.len && bgp_listen_range_has (&p, &o->prefix))
      {
	if (o->len == p.len)
	  return;
	split = 1;
      }
  if (!split)
    {
      vec_foreach (k, gk)
	{
	  vec_add2 (*keys, v, 1);
	  bgp_auth_prefix_to_vpp (&p.prefix, p.len, !p.is_ip6, k, v);
	}
      return;
    }
  p.len++;
  bgp_auth_range_keys (r, p, gk, keys);
  (p.is_ip6 ? p.prefix.ip6.as_u8 : p.prefix.ip4.as_u8)[(p.len - 1) / 8] |=
    0x80 >> ((p.len - 1) % 8);
  bgp_auth_range_keys (r, p, gk, keys);
}

/* Does the listener have keys of a listen range with the address (0: any)? */
int
bgp_auth_range_has_keys (ip46_address_t *addr)
{
  bgp_main_t *bm = bgp_get_main ();
  bgp_listen_range_t *r;
  bgp_tcp_key_t *gk;

  vec_foreach (r, bm->listen_ranges)
    if (!addr || bgp_listen_range_has (r, addr))
      {
	gk = bgp_auth_group_keys (vec_elt_at_index (bm->peer_groups, r->group - 1));
	int has = vec_len (gk) > 0;
	bgp_auth_keys_free (gk);
	if (has)
	  return 1;
      }
  return 0;
}

/* Main thread */
static void
bgp_auth_unregister (u32 *indices)
{
  u32 *i;

  if (!vec_len (indices))
    return;
  bgp_main_thread_lock ();
  vec_foreach (i, indices)
    app_crypto_del_tcp_ao_key (bgp_get_main ()->app_index, *i);
  bgp_main_thread_unlock ();
}

static int
bgp_auth_register (transport_ao_key_t *keys, u32 **indices)
{
  transport_ao_key_t *k;
  int rv = 0;

  *indices = 0;
  if (!vec_len (keys))
    return 0;
  bgp_main_thread_lock ();
  vec_foreach (k, keys)
    {
      u32 index;
      if ((rv = app_crypto_add_tcp_ao_key (bgp_get_main ()->app_index, k, &index)))
	break;
      vec_add1 (*indices, index);
    }
  bgp_main_thread_unlock ();
  if (rv)
    {
      bgp_auth_unregister (*indices);
      vec_free (*indices);
    }
  return rv;
}

/* The keys of the peer, or for a listener (0) of all peers and listen ranges of the
 * family, go into the endpoint of a connect or listen. bgp_auth_done() after it, always. */
int
bgp_auth_endpoint (session_endpoint_cfg_t *sep, bgp_peer_config_t *peer, u32 **indices)
{
  transport_ao_key_t *keys = 0, *v;
  transport_endpt_ext_cfg_t *cfg;
  bgp_main_t *bm = bgp_get_main ();
  bgp_listen_range_t *r;
  bgp_peer_config_t *p;
  bgp_tcp_key_t *k;
  int rv;

  vec_foreach (p, bm->peers)
    if (peer ? p == peer : !p->dynamic && ip46_address_is_ip4 (&p->remote_addr) == sep->is_ip4)
      vec_foreach (k, p->tcp_keys)
	{
	  vec_add2 (keys, v, 1);
	  bgp_auth_to_vpp (p, k, v);
	}
  if (!peer)
    vec_foreach (r, bm->listen_ranges)
      if (r->is_ip6 != sep->is_ip4)
	{
	  k = bgp_auth_group_keys (vec_elt_at_index (bm->peer_groups, r->group - 1));
	  if (k)
	    bgp_auth_range_keys (r, *r, k, &keys);
	  bgp_auth_keys_free (k);
	}
  *indices = 0;
  /* their list has a length of 16 bits */
  rv = vec_len (keys) > 16000 ? SESSION_E_NOEXTCFG : bgp_auth_register (keys, indices);
  vec_zero (keys);
  vec_free (keys);
  if (!rv && vec_len (*indices))
    {
      u32 len = sizeof (transport_endpt_tcp_ao_cfg_t) + vec_len (*indices) * sizeof (u32);

      session_endpoint_init_ext_cfgs (sep, len + TRANSPORT_ENDPT_EXT_CFG_HEADER_SIZE + 1);
      cfg = session_endpoint_add_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_TCP_AO, len);
      cfg->tcp_ao.min_ttl = 0; /* bgp_gtsm.c */
      clib_memcpy (cfg->tcp_ao.key_indices, *indices, vec_len (*indices) * sizeof (u32));
    }
  return rv;
}

void
bgp_auth_done (session_endpoint_cfg_t *sep, u32 **indices)
{
  session_endpoint_free_ext_cfgs (sep);
  bgp_auth_unregister (*indices);
  vec_free (*indices);
}

typedef struct
{
  vnet_connect_args_t a;
  u32 *indices;
} bgp_auth_connect_t;

static void
bgp_auth_connect_done (void *arg)
{
  u32 *indices = *(u32 **) arg;

  if (bgp_is_enabled ())
    bgp_auth_unregister (indices);
  vec_free (indices);
}

/* On the thread that runs the connects: here vnet_connect2 connects at once,
 * so the keys can go after it. It frees the endpoint's copy of their indices,
 * and reports a failure through the connected callback. */
static void
bgp_auth_connect_rpc (void *arg)
{
  bgp_auth_connect_t *c = arg;

  vnet_connect2 (&c->a);
  vlib_rpc_call_main_thread (bgp_auth_connect_done, (u8 *) &c->indices, sizeof (c->indices));
  clib_mem_free (c);
}

/* vnet_connect2, with the keys of the peer */
int
bgp_auth_connect (vnet_connect_args_t *a, bgp_peer_config_t *peer)
{
  bgp_auth_connect_t *c;
  u32 *indices;
  int rv;

  if (!peer || !vec_len (peer->tcp_keys))
    return vnet_connect2 (a);
  if ((rv = bgp_auth_endpoint (&a->sep_ext, peer, &indices)))
    {
      vlib_log_warn (bgp_get_main ()->log_class, "Peer %U: VPP does not take the TCP key: %U",
		     format_bgp_addr, &peer->remote_addr, format_session_error, rv);
      return rv;
    }
  c = clib_mem_alloc (sizeof (*c));
  c->a = *a;
  c->indices = indices;
  session_send_rpc_evt_to_thread (transport_cl_thread (), bgp_auth_connect_rpc, c);
  return 0;
}

typedef struct
{
  session_handle_t handle;
  u32 *add; /* app crypto indices */
  u8 del, send_id, recv_id;
} bgp_auth_change_t;

static void
bgp_auth_change_done (void *arg)
{
  bgp_auth_change_t *c = *(bgp_auth_change_t **) arg;

  if (bgp_is_enabled ())
    bgp_auth_unregister (c->add);
  vec_free (c->add);
  clib_mem_free (c);
}

static void
bgp_auth_change_failed (void *arg)
{
  bgp_session_t *s = bgp_session_by_handle (*(session_handle_t *) arg);

  if (!s)
    return;
  vlib_log_warn (bgp_get_main ()->log_class,
		 "Peer %U: the connection did not take the TCP-AO key change: "
		 "resetting it",
		 format_bgp_addr, &s->remote_addr);
  bgp_session_stop (s, BGP_ERR_CEASE, BGP_ERR_CEASE_CONFIG_CHANGE, BGP_RETRY_CLEAR);
}

/* On the thread of the connection */
static void
bgp_auth_change_rpc (void *arg)
{
  bgp_auth_change_t *c = arg;
  session_t *s = session_get_from_handle_if_valid (c->handle);
  transport_endpt_attr_t attr;
  int rv = 0;
  u32 *i;

  if (s)
    {
      vec_foreach (i, c->add)
	{
	  attr = (transport_endpt_attr_t) { .type = TRANSPORT_ENDPT_ATTR_AO_KEY_ADD,
					    .ao_key_add.index = *i };
	  rv |= session_transport_attribute (s, 0 /* is_get */, &attr);
	}
      if (c->del)
	{
	  attr = (transport_endpt_attr_t) { .type = TRANSPORT_ENDPT_ATTR_AO_KEY_DEL,
					    .ao_key_del = { .send_id = c->send_id,
							    .recv_id = c->recv_id } };
	  rv |= session_transport_attribute (s, 0 /* is_get */, &attr);
	}
      if (rv)
	vlib_rpc_call_main_thread (bgp_auth_change_failed, (u8 *) &c->handle, sizeof (c->handle));
    }
  vlib_rpc_call_main_thread (bgp_auth_change_done, (u8 *) &c, sizeof (c));
}

/* Add a TCP-AO key to the established connection, or delete one. An added key
 * becomes our RNextKeyID: the peer is asked to send with it, and does so once
 * it has it (RFC 5925 7.5.2). We do the same when the peer asks, so the keys
 * of both ends change over without a reset. A key in use can't be deleted:
 * then the session is reset and comes back with the other keys. */
static void
bgp_auth_live_change (bgp_peer_config_t *peer, bgp_session_t *s, bgp_tcp_key_t *add,
		      bgp_tcp_key_t *del)
{
  bgp_auth_change_t *c = clib_mem_alloc (sizeof (*c));
  transport_ao_key_t *keys = 0;
  int rv = 0;

  clib_memset (c, 0, sizeof (*c));
  c->handle = s->vpp_session_handle;
  if (add)
    {
      vec_validate (keys, 0);
      bgp_auth_to_vpp (peer, add, keys);
      keys[0].flags |= TRANSPORT_AO_KEY_F_RNEXT;
      rv = bgp_auth_register (keys, &c->add);
      vec_zero (keys);
      vec_free (keys);
    }
  if (del)
    {
      c->del = 1;
      c->send_id = del->send_id;
      c->recv_id = del->recv_id;
    }
  if (rv)
    {
      bgp_auth_change_failed (&c->handle);
      clib_mem_free (c);
      return;
    }
  session_send_rpc_evt_to_thread (session_thread_from_handle (c->handle), bgp_auth_change_rpc, c);
}

#else /* a VPP without TCP authentication: bgp_ctl_peer_tcp_key refuses keys */

int
bgp_auth_endpoint (session_endpoint_cfg_t *sep, bgp_peer_config_t *peer, u32 **indices)
{
  *indices = 0;
  return 0;
}

int
bgp_auth_is_key_setting (u8 *setting)
{
  return 0;
}

int
bgp_auth_range_has_keys (ip46_address_t *addr)
{
  return 0;
}

void
bgp_auth_done (session_endpoint_cfg_t *sep, u32 **indices)
{
}

int
bgp_auth_connect (vnet_connect_args_t *a, bgp_peer_config_t *peer)
{
  return vnet_connect2 (a);
}

static void
bgp_auth_live_change (bgp_peer_config_t *peer, bgp_session_t *s, bgp_tcp_key_t *add,
		      bgp_tcp_key_t *del)
{
}

#endif

static u8
bgp_auth_is_ao (bgp_peer_config_t *peer)
{
  return vec_len (peer->tcp_keys) && peer->tcp_keys[0].alg != BGP_TCP_KEY_MD5;
}

/* Add, replace or delete a key. MD5: the peer has that one only; secret 0 and
 * is_add 0 delete it. Takes the secret vector. */
clib_error_t *
bgp_ctl_peer_tcp_key (ip46_address_t *addr, u8 is_add, bgp_tcp_key_t *key)
{
  bgp_peer_config_t *peer = bgp_peer_lookup (addr);
  u8 md5 = key->alg == BGP_TCP_KEY_MD5, was_ao, live;
  bgp_tcp_key_t old = { 0 }, *k;
  clib_error_t *err = 0;
  bgp_session_t *s;
  u32 n_before;

  if (!BGP_HAVE_TCP_AUTH)
    err = clib_error_return (0, "this VPP has no TCP-MD5 and TCP-AO (it needs "
				"27.02)");
  else if (!peer)
    err = clib_error_return (0, "peer not found");
  else if (key->alg >= BGP_TCP_KEY_N_ALGS)
    err = clib_error_return (0, "unknown algorithm");
  else if (is_add && (!vec_len (key->secret) || vec_len (key->secret) > BGP_TCP_KEY_MAX_LEN))
    err = clib_error_return (0, "the secret must have 1 to %u characters", BGP_TCP_KEY_MAX_LEN);
  if (err)
    goto done;

  was_ao = bgp_auth_is_ao (peer);
  n_before = vec_len (peer->tcp_keys);
  if (is_add && n_before && was_ao == md5)
    {
      err = clib_error_return (0, "the peer has %s: delete it first",
			       was_ao ? "TCP-AO keys" : "a TCP-MD5 password");
      goto done;
    }

  vec_foreach (k, peer->tcp_keys)
    if (md5 || (k->send_id == key->send_id && k->recv_id == key->recv_id))
      break;
    else if (is_add && (k->send_id == key->send_id || k->recv_id == key->recv_id))
      {
	err = clib_error_return (0, "another key has this send-id or recv-id");
	goto done;
      }
  if (k == vec_end (peer->tcp_keys))
    k = 0;
  if (!is_add && (!k || was_ao == md5))
    {
      err = md5 ? 0 : clib_error_return (0, "key not found");
      goto done;
    }
  if (is_add && k && k->alg == key->alg && k->exclude_options == key->exclude_options &&
      vec_is_equal (k->secret, key->secret))
    goto done; /* no change */

  bgp_main_thread_lock ();
  /* The connection keeps running if it only gets one more TCP-AO key, or
   * loses one of several */
  live = !md5 && (is_add ? !k && n_before : n_before > 1);
  if (k)
    {
      old = *k;
      vec_delete (peer->tcp_keys, 1, k - peer->tcp_keys);
    }
  if (is_add)
    {
      vec_add1 (peer->tcp_keys, *key);
      key->secret = 0;
    }
  if (bgp_is_enabled ())
    {
      if (!peer->dynamic) /* the listener has its group's */
	err = bgp_listen_update ();
      s = bgp_session_find_by_peer (addr);
      if (s && live && s->state == BGP_STATE_ESTABLISHED)
	bgp_auth_live_change (peer, s, is_add ? vec_end (peer->tcp_keys) - 1 : 0,
			      is_add ? 0 : &old);
      else if (s && s->state != BGP_STATE_IDLE)
	bgp_session_stop (s, BGP_ERR_CEASE, BGP_ERR_CEASE_CONFIG_CHANGE, BGP_RETRY_CLEAR);
    }
  bgp_main_thread_unlock ();
  bgp_auth_key_free (&old);

done:
  bgp_auth_key_free (key);
  return err;
}

void
bgp_auth_show (vlib_main_t *vm, bgp_peer_config_t *peer)
{
  bgp_tcp_key_t *k;

  if (!vec_len (peer->tcp_keys))
    return;
  if (!bgp_auth_is_ao (peer))
    {
      vlib_cli_output (vm, "    TCP authentication: MD5 (RFC 2385)");
      return;
    }
  vlib_cli_output (vm, "    TCP authentication: TCP-AO (RFC 5925), %u key(s)",
		   vec_len (peer->tcp_keys));
  vec_foreach (k, peer->tcp_keys)
    vlib_cli_output (vm, "      send-id %u recv-id %u %s%s", k->send_id, k->recv_id,
		     bgp_tcp_key_alg_names[k->alg], k->exclude_options ? " exclude-options" : "");
}

BGP_CLI (bgp_peer_password_command, "bgp peer password",
	 "bgp peer password <addr> <secret> | none  (TCP-MD5, RFC 2385)")
{
  bgp_tcp_key_t key = { .alg = BGP_TCP_KEY_MD5 };
  clib_error_t *err;
  ip46_address_t addr;
  u8 is_add;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  if ((err = bgp_tcp_key_parse (input, &key, &is_add)))
    return err;
  return bgp_ctl_peer_tcp_key (&addr, is_add, &key);
}

BGP_CLI (bgp_peer_tcp_ao_command, "bgp peer tcp-ao",
	 "bgp peer tcp-ao <addr> send-id <n> recv-id <n> "
	 "[algorithm hmac-sha-1-96|aes-128-cmac-96] [exclude-options] "
	 "secret <text> | del  (RFC 5925)")
{
  bgp_tcp_key_t key = { .alg = BGP_TCP_KEY_HMAC_SHA_1_96 };
  clib_error_t *err;
  ip46_address_t addr;
  u8 is_add;

  if (!unformat (input, "%U", unformat_bgp_addr, &addr))
    return clib_error_return (0, "peer address required");
  if ((err = bgp_tcp_key_parse (input, &key, &is_add)))
    return err;
  return bgp_ctl_peer_tcp_key (&addr, is_add, &key);
}
