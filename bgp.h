/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

#ifndef included_bgp_h
#define included_bgp_h

#include <regex.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vppinfra/mhash.h>
#include <vnet/fib/fib_source.h>

/* BGP Constants */
#define BGP_PORT 179

/* Encode the owning BGP thread index together with the session pool index.
 *
 * A bgp_session lives in the per-thread pool bm->wrk[thread].session_pool, but
 * the VPP transport session that references it (via session_t->opaque) and the
 * connected callback's api_context may be delivered on a *different* VPP worker
 * thread. Encoding the owning thread lets every callback locate the
 * bgp_session in the correct pool regardless of which thread it runs on. */
#define BGP_REF_INVALID ((u32) ~0)

/* The thread that owns all BGP state: sessions, FSM, timers, RIB, peer
 * config. VPP still places each TCP connection on the worker that receives
 * its packets (RSS / rx-placement); the transport callbacks on that worker
 * only forward events here (see bgp_session.c). The main thread also runs the
 * CLI, the binary API and bgp-process, so nothing BGP-side runs concurrently. */
#define BGP_THREAD_INDEX	    0
#define BGP_REF_MAKE(thread, index) (((thread) << 24) | ((index) & 0x00FFFFFF))
#define BGP_REF_THREAD(ref)	    (((ref) >> 24) & 0xFF)
#define BGP_REF_INDEX(ref)	    ((ref) & 0x00FFFFFF)

/* Redistribute flags */
#define BGP_REDISTRIBUTE_CONNECTED (1 << 0)
#define BGP_REDISTRIBUTE_STATIC	   (1 << 1)
#define BGP_VERSION		   4
#define BGP_HEADER_LEN		   19
#define BGP_MAX_MESSAGE_SIZE	   4096
#define BGP_MAX_PEERS		   1024	 /* one session each, in a pool of fixed size */
#define BGP_MAX_EXT_MESSAGE_SIZE   65535 /* RFC 8654 */
#define BGP_MARKER_SIZE		   16

/* Size of the dedicated heap backing BGP session and route allocations.
 * Backed by mmap with demand-zero pages, so the full reservation only costs
 * virtual address space - resident memory grows with actual utilization. */
#define BGP_MEM_HEAP_SIZE (256 << 20) /* 256MB */

/* BGP Timers (in seconds) */
#define BGP_HOLD_TIME_DEFAULT	       180
#define BGP_KEEPALIVE_TIME_DEFAULT     60
#define BGP_CONNECT_RETRY_TIME_DEFAULT 120

/* Session FSM timers:
 *   BGP_HOLD_TIME_INITIAL    hold timer while waiting for the peer's OPEN
 *                            (OpenSent, and passive Active with a transport).
 *   BGP_IDLE_HOLD_INITIAL    first delay before reconnecting after a fault.
 *                            Doubles on every fault up to BGP_IDLE_HOLD_MAX,
 *                            and resets once a session stays Established
 *                            that long.
 *   BGP_SESSION_CLEAR_DELAY  reconnect delay after "clear bgp session". */
#define BGP_HOLD_TIME_INITIAL	240
#define BGP_IDLE_HOLD_INITIAL	30
#define BGP_IDLE_HOLD_MAX	3600
#define BGP_SESSION_CLEAR_DELAY 5

/* BGP Path Attribute Flags */
#define BGP_ATTR_FLAG_OPTIONAL	 0x80
#define BGP_ATTR_FLAG_TRANSITIVE 0x40
#define BGP_ATTR_FLAG_PARTIAL	 0x20
#define BGP_ATTR_FLAG_EXTENDED	 0x10
/* Well-known communities (RFC 1997) and what they allow */
#define BGP_COMM_NO_EXPORT	     0xFFFFFF01
#define BGP_COMM_NO_ADVERTISE	     0xFFFFFF02
#define BGP_COMM_NO_EXPORT_SUBCONFED 0xFFFFFF03
#define BGP_WK_NO_EXPORT	     1	/* not out of the AS or confederation */
#define BGP_WK_NO_ADVERTISE	     2	/* to no peer */
#define BGP_WK_LLGR_STALE	     4	/* RFC 9494: least preferred, LLGR peers only */
#define BGP_WK_NO_LLGR		     8	/* RFC 9494: not kept as long-lived stale */
#define BGP_WK_NO_EXPORT_SUBCONFED   16 /* nor to another member AS */
#define BGP_COMM_LLGR_STALE	     0xFFFF0006
#define BGP_COMM_NO_LLGR	     0xFFFF0007
/* Attributes passed on with a route, at most this many bytes of them */
#define BGP_PASS_ATTRS_MAX 4096

/* BGP Message Types */
typedef enum
{
  BGP_MSG_OPEN = 1,
  BGP_MSG_UPDATE = 2,
  BGP_MSG_NOTIFICATION = 3,
  BGP_MSG_KEEPALIVE = 4,
  BGP_MSG_ROUTE_REFRESH = 5,
} bgp_msg_type_t;

/* BGP Capability Codes */
#define BGP_CAP_MULTIPROTOCOL	    1
#define BGP_CAP_ROUTE_REFRESH	    2
#define BGP_CAP_AS4		    65 /* RFC 6793: 4-octet AS numbers */
#define BGP_CAP_ADD_PATH	    69 /* RFC 7911 */
#define BGP_AS_TRANS		    23456
#define BGP_CAP_ENHANCED_RR	    70 /* RFC 7313 */
#define BGP_CAP_GRACEFUL_RESTART    64 /* RFC 4724 */
#define BGP_CAP_LLGR		    71 /* RFC 9494 */
#define BGP_CAP_EXT_NEXTHOP	    5  /* RFC 8950 */
#define BGP_CAP_EXT_MESSAGE	    6  /* RFC 8654 */
#define BGP_GR_RESTART_TIME_DEFAULT 120
#define BGP_GR_STALE_TIME_DEFAULT   360

/* ADD-PATH send/receive flags (RFC 7911 section 4), also used for the per-peer
 * configuration. */
#define BGP_ADDPATH_RECEIVE 1
#define BGP_ADDPATH_SEND    2

/* ROUTE-REFRESH message subtypes (RFC 7313) */
#define BGP_RR_NORMAL 0
#define BGP_RR_BORR   1 /* Beginning of Route Refresh */
#define BGP_RR_EORR   2 /* End of Route Refresh */

/* BGP FSM States */
typedef enum
{
  BGP_STATE_IDLE = 0,
  BGP_STATE_CONNECT,
  BGP_STATE_ACTIVE,
  BGP_STATE_OPEN_SENT,
  BGP_STATE_OPEN_CONFIRM,
  BGP_STATE_ESTABLISHED,
} bgp_state_t;

/* BGP Connection Mode */
typedef enum
{
  BGP_CONN_MODE_ACTIVE = 0,  /* Actively initiate connection */
  BGP_CONN_MODE_PASSIVE = 1, /* Wait for peer to connect */
} bgp_conn_mode_t;

/* BGP Connection State */
typedef enum
{
  BGP_CONN_STATE_LISTEN,
  BGP_CONN_STATE_CONNECTING,
  BGP_CONN_STATE_ESTABLISHED,
  BGP_CONN_STATE_TRANSPORT_CLOSED,
  BGP_CONN_STATE_APP_CLOSED,
  BGP_CONN_STATE_CLOSED
} bgp_conn_state_t;

/* BGP Error Codes */
typedef enum
{
  BGP_ERR_HEADER = 1,
  BGP_ERR_OPEN = 2,
  BGP_ERR_UPDATE = 3,
  BGP_ERR_HOLD_TIMER = 4,
  BGP_ERR_FSM = 5,
  BGP_ERR_CEASE = 6,
} bgp_error_code_t;

/* FSM error subcodes (RFC 6608) */
#define BGP_ERR_FSM_UNSPECIFIC	     0
#define BGP_ERR_FSM_UNEX_OPENSENT    1
#define BGP_ERR_FSM_UNEX_OPENCONFIRM 2
#define BGP_ERR_FSM_UNEX_ESTABLISHED 3

/* Cease subcodes (RFC 4486) */
#define BGP_ERR_CEASE_ADMIN_SHUTDOWN	2
#define BGP_ERR_CEASE_PEER_DECONFIGURED 3
#define BGP_ERR_CEASE_ADMIN_RESET	4
#define BGP_ERR_CEASE_CONFIG_CHANGE	6
#define BGP_ERR_CEASE_COLLISION		7
#define BGP_ERR_CEASE_BFD_DOWN		10 /* RFC 9384 */

/* Why a received route was not stored (bgp_evpn_limits.c). */
#define foreach_bgp_drop_reason                                                                    \
  _ (BD_LIMIT, "bd-limit", "max-routes-per-bd reached for the VNI")                                \
  _ (TOTAL_LIMIT, "total-limit", "max-routes, max-ipv4-routes or max-ipv6-routes reached")         \
  _ (PEER_LIMIT, "peer-limit", "the peer's max-routes reached")                                    \
  _ (MEMORY, "low-memory",                                                                         \
     "free memory below min-free-memory (main heap) "                                              \
     "or the BGP heap reserve")

typedef enum
{
#define _(sym, name, desc) BGP_DROP_##sym,
  foreach_bgp_drop_reason
#undef _
    BGP_DROP_N_REASONS,
} bgp_drop_reason_t;

/* Memory guard rails (bgp l2vpn evpn limits / startup config). 0 means no
 * limit. Lowering a limit never removes routes already stored; it only stops
 * new ones. */
typedef struct
{
  u32 max_routes_per_bd; /* EVPN routes stored per VNI (bridge domain) */
  u32 max_routes;	 /* EVPN routes stored in total */
  u32 max_tunnels;	 /* VXLAN tunnels BGP programs */
  u64 min_free_memory;	 /* refuse new routes/tunnels below this many free
			  * bytes of main heap */
  u32 max_ipv4_routes;	 /* IPv4 unicast paths stored in total */
  u32 max_ipv6_routes;	 /* IPv6 unicast paths stored in total */
} bgp_limits_t;

#define BGP_LIMIT_DEFAULT_ROUTES_PER_BD 32768
#define BGP_LIMIT_DEFAULT_ROUTES	262144
#define BGP_LIMIT_DEFAULT_TUNNELS	8192
#define BGP_LIMIT_DEFAULT_MIN_FREE	(64ULL << 20)
#define BGP_LIMIT_DEFAULT_IPV4_ROUTES	262144
#define BGP_LIMIT_DEFAULT_IPV6_ROUTES	262144
/* The BGP heap (IPv4 and IPv6 RIB, Adj-RIB-In, sessions) is fixed in size, and an
 * allocation failure there stops VPP. New IPv4 and IPv6 routes are refused while its
 * free space is below 1/BGP_HEAP_RESERVE_DIV of it plus twice the largest
 * pool or hash in it that is close to growing: growing one allocates the new
 * copy before the old one is freed. The new copies are also allocated on trial:
 * free space may be in pieces too small for them. */
#define BGP_HEAP_RESERVE_DIV 16
/* The BGP heap is sampled again after this many unicast paths added or removed */
#define BGP_HEAP_SAMPLE_ROUTES 4096
#define BGP_HEAP_MIN_SIZE      (16ULL << 20)
/* A peer that reads slower than we send queues at most this much; past it
 * the session is reset (Cease / Out of Resources) rather than use up memory. */
#define BGP_TX_BACKLOG_MAX (64 << 20)

/* Routes held per VNI, for max-routes-per-bd. */
typedef struct
{
  u32 vni;
  u32 routes;	     /* EVPN routes stored for the VNI */
  u64 dropped;	     /* cumulative */
  u8 refresh_wanted; /* dropped since the last ROUTE-REFRESH */
  u32 stat_routes;   /* stats segment gauges (~0: not created) */
  u32 stat_dropped;
} bgp_evpn_vni_count_t;

/* Per-peer route counters, cumulative since the peer was configured.
 * "accepted" (stored) and "imported" (passes import policy) are current
 * values computed from the RIB; filtered = accepted - imported. */
typedef struct
{
  u64 evpn_received;  /* EVPN NLRIs advertised to us (incl. replacements) */
  u64 evpn_withdrawn; /* EVPN NLRIs withdrawn */
  u64 evpn_dropped[BGP_DROP_N_REASONS];
  u32 evpn_routes; /* EVPN routes stored now */
  u64 ipv4_received;
  u64 ipv4_withdrawn;
  u64 ipv6_received;
  u64 ipv6_withdrawn;
  u64 ipv4_dropped[BGP_DROP_N_REASONS];
  u32 ipv4_routes; /* IPv4 paths stored now */
  u64 ipv6_dropped[BGP_DROP_N_REASONS];
  u32 ipv6_routes;	/* IPv6 paths stored now */
  u64 as_path_rejected; /* NLRIs treated as withdrawn: AS loop or first AS */
  u8 stats_created;
  u32 stat[6]; /* stats segment gauges, see bgp_evpn_limits.c */
} bgp_peer_counters_t;

/* What to do after a session is stopped (see bgp_session_stop). */
typedef enum
{
  BGP_RETRY_NONE = 0,  /* Administrative stop: do not reconnect */
  BGP_RETRY_IDLE_HOLD, /* Fault: reconnect after the peer's idle-hold backoff */
  BGP_RETRY_CLEAR,     /* Admin reset: reset backoff, reconnect after 5s */
  BGP_RETRY_CONNECT,   /* TCP connect failed: reconnect after connect-retry */
  BGP_RETRY_NOW,       /* Reconnect on the next bgp-process tick */
} bgp_retry_t;

/* BGP Address Family */
typedef enum
{
  BGP_AFI_IPV4 = 1,
  BGP_AFI_IPV6 = 2,
  BGP_AFI_L2VPN = 25,
} bgp_afi_t;

/* BGP Subsequent Address Family */
typedef enum
{
  BGP_SAFI_UNICAST = 1,
  BGP_SAFI_MULTICAST = 2,
  BGP_SAFI_MPLS_VPN = 128,
  BGP_SAFI_EVPN = 70,
} bgp_safi_t;

/* EVPN Route Types (RFC 7432) */
typedef enum
{
  BGP_EVPN_ETHERNET_AUTO_DISCOVERY = 1,
  BGP_EVPN_MAC_IP_ADVERTISEMENT = 2,
  BGP_EVPN_INCLUSIVE_MULTICAST = 3,
  BGP_EVPN_ETHERNET_SEGMENT = 4,
  BGP_EVPN_IP_PREFIX = 5,
} bgp_evpn_route_type_t;

/* BGP Path Attributes */
typedef enum
{
  BGP_ATTR_ORIGIN = 1,
  BGP_ATTR_AS_PATH = 2,
  BGP_ATTR_NEXT_HOP = 3,
  BGP_ATTR_MED = 4,
  BGP_ATTR_LOCAL_PREF = 5,
  BGP_ATTR_ATOMIC_AGGREGATE = 6,
  BGP_ATTR_AGGREGATOR = 7,
  BGP_ATTR_COMMUNITIES = 8,
  BGP_ATTR_ORIGINATOR_ID = 9, /* RFC 4456 */
  BGP_ATTR_CLUSTER_LIST = 10,
  BGP_ATTR_MP_REACH_NLRI = 14,
  BGP_ATTR_MP_UNREACH_NLRI = 15,
  BGP_ATTR_EXTENDED_COMMUNITIES = 16,
  BGP_ATTR_AS4_PATH = 17,
  BGP_ATTR_AS4_AGGREGATOR = 18,
  BGP_ATTR_LARGE_COMMUNITIES = 32,
  BGP_ATTR_PMSI_TUNNEL = 22,
} bgp_attr_type_t;

/* EVPN Extended Community Types */
typedef enum
{
  BGP_EVPN_EXT_COM_ESI_LABEL = 0x01,
  BGP_EVPN_EXT_COM_ES_IMPORT = 0x02,
  BGP_EVPN_EXT_COM_RT = 0x02,	 /* Route Target */
  BGP_EVPN_EXT_COM_ENCAP = 0x0c, /* RFC 9012 */
} bgp_evpn_ext_com_type_t;

/* EVPN extended communities of type 0x06 (RFC 7432 section 7, RFC 9135) */
#define BGP_EXT_COM_TYPE_EVPN	  0x06
#define BGP_EVPN_SUB_MAC_MOBILITY 0x00
#define BGP_EVPN_SUB_ESI_LABEL	  0x01 /* flags bit 0: single-active */
#define BGP_EVPN_SUB_ES_IMPORT	  0x02 /* 6-byte ES-Import route target */
#define BGP_EVPN_SUB_ROUTER_MAC	  0x03 /* 6-byte router MAC (RFC 9135) */
#define BGP_EVPN_SUB_DF_ELECTION  0x06 /* RFC 8584 2.2, RFC 9785 3 */

/* DF election: the algorithm, the capability bitmap (bit 0 is the first bit
 * on the wire) and the preference of one PE */
#define BGP_EVPN_DF_MODULO	 0
#define BGP_EVPN_DF_HRW		 1
#define BGP_EVPN_DF_HIGHEST_PREF 2
#define BGP_EVPN_DF_LOWEST_PREF	 3
#define BGP_EVPN_DF_CAP_DP	 0x8000 /* bit 0: Don't Preempt */
#define BGP_EVPN_DF_CAP_AC_DF	 0x4000 /* bit 1 */
#define BGP_EVPN_DF_DEFAULT_PREF 32767

/* Duplicate MAC detection (RFC 7432 15.1): M moves in N seconds */
#define BGP_STARTUP_RETRY_DEFAULT  60
#define BGP_EVPN_DUP_MOVES_DEFAULT 5
#define BGP_EVPN_DUP_TIME_DEFAULT  180

typedef struct
{
  u8 alg;
  u16 caps;
  u16 pref;
} bgp_evpn_df_t;

typedef struct
{
  ip4_address_t addr;
  bgp_evpn_df_t df;
} bgp_evpn_es_member_t;

/* Ethernet tag of a per-ES Ethernet A-D route (RFC 7432 section 8.2) */
#define BGP_EVPN_MAX_ET 0xFFFFFFFF
/* BGP Extended Community (for Route Target). Route targets (subtype 0x02)
 * by type (RFC 4360); as == BGP_RT_ANY_AS is a wildcard (import only):
 *   0x00  2-byte AS : 4-byte value      as = AS, val = value
 *   0x01  IPv4 address : 2-byte value   as = address (host order), val
 *   0x02  4-byte AS : 2-byte value      as = AS, val */
typedef struct
{
  u8 type;    /* Extended community type */
  u8 subtype; /* Extended community subtype */
  u32 as;     /* Global administrator */
  u32 val;    /* Local administrator */
} bgp_ext_community_t;

#define BGP_RT_ANY_AS ((u32) ~0)

/* BGP RIB Entry Source */
typedef enum
{
  BGP_RIB_SOURCE_PEER = 0,   /* Received from BGP peer */
  BGP_RIB_SOURCE_LOCAL = 1,  /* Locally configured */
  BGP_RIB_SOURCE_STATIC = 3, /* Static configuration */
} bgp_rib_source_t;

/* BGP RIB Entry Flags */
#define BGP_RIB_FLAG_VALID	   (1 << 0) /* Route is valid */
#define BGP_RIB_FLAG_BEST	   (1 << 1) /* Best path selected */
#define BGP_RIB_FLAG_ADVERTISED	   (1 << 2) /* Advertised to peers */
#define BGP_RIB_FLAG_FIB_INSTALLED (1 << 3) /* Installed in FIB */
#define BGP_RIB_FLAG_STALE	   (1 << 4) /* Awaiting refresh (RFC 7313) */
#define BGP_RIB_FLAG_COUNTED	   (1 << 5) /* in its peer's ipv4_routes */
#define BGP_RIB_FLAG_MULTIPATH	   (1 << 6) /* in the FIB next to the best */
#define BGP_RIB_FLAG_DAMPED	   (1 << 7) /* suppressed by flap damping */
#define BGP_MAX_PATHS		   64

/* One path for an IPv4 unicast prefix, from one source (peer) */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* Prefix information */
  ip4_address_t prefix;
  u8 prefix_len;

  /* Path attributes */
  ip4_address_t next_hop;
  u32 local_pref;
  u32 med;		    /* 0 when the peer sent none */
  u8 origin;		    /* Origin: IGP, EGP, or Incomplete */
  u32 *as_path;		    /* AS path (vector of AS numbers) */
  bgp_ext_community_t *rts; /* route targets */
  u8 *pass_attrs;	    /* passed on as received: (extended) COMMUNITIES, LARGE_COMMUNITY,
			     * ATOMIC_AGGREGATE, AGGREGATOR (stored 4-octet) and
			     * unknown optional transitive ones (Partial set) */
  u8 wk;		    /* BGP_WK_*: from well-known communities */
  u32 originator_id;	    /* ORIGINATOR_ID (network order), 0: none */
  u8 cluster_len;	    /* CLUSTER_LIST length (RFC 4456 best path) */

  /* Used by the decision process */
  u32 neighbor_as; /* leftmost AS of the path, 0 if empty */
  u8 from_ibgp;
  u8 from_confed;  /* from another member AS: internal (RFC 5065 5.3) */
  u32 peer_bgp_id; /* network order */
  ip46_address_t peer_addr;

  /* Metadata */
  u32 peer_session_index; /* Source peer session (or ~0 for local) */
  bgp_rib_source_t source;
  u8 flags;		   /* BGP_RIB_FLAG_* */
  u8 rpki;		   /* BGP_RPKI_* (RFC 6811) */
  u32 nh_index;		   /* bgp_main.nhs, ~0: not tracked (local routes) */
  f64 timestamp;	   /* when received, or last changed by the peer */
  f64 installed;	   /* in a FIB since then, 0: not in one */
  u32 path_id;		   /* ADD-PATH (RFC 7911) path ID from the peer, else 0 */
  u8 confed_len;	   /* RFC 5065: as_path starts with this many ASNs of
			    * AS_CONFED_SEQUENCE (not counted in its length) */
  u8 as_set;		   /* the path had an AS_SET: 1 in its length (RFC 4271
			    * 9.1.2.2); its ASNs are not in as_path */
  ip6_address_t next_hop6; /* RFC 8950: an IPv6 next hop (next_hop is 0) */
  u32 adj_next;		   /* Adj-RIB-In: next path of the prefix, ~0: none */
} bgp_rib_entry_t;

/* A next hop of IPv4 paths, resolved in the main table (bgp_rib.c). */
typedef struct
{
  ip4_address_t addr;
  u32 refcount;	     /* paths using it */
  u8 reachable;	     /* resolved by a route other than the default drop */
  ip4_address_t via; /* the route it resolves through */
  u8 via_len;
  u16 cost; /* IGP cost: the preference of that route's paths */
} bgp_nh_t;

/* Attributes of an IPv4 unicast route, as received. The vectors stay the
 * caller's. */
typedef struct
{
  ip4_address_t next_hop;
  u32 local_pref;
  u32 med;
  u8 origin;
  u32 *as_path;
  bgp_ext_community_t *rts;
  u8 *pass_attrs;
  u8 wk;
  u32 path_id;		   /* ADD-PATH path ID, 0 without ADD-PATH */
  u8 confed_len;	   /* leading AS_CONFED_SEQUENCE ASNs in as_path */
  u8 as_set;		   /* the path had an AS_SET: 1 in its length */
  ip6_address_t next_hop6; /* RFC 8950 IPv6 next hop, else zero */
} bgp_rib_attrs_t;

int bgp_rib_attrs_equal (bgp_rib_entry_t *e, bgp_rib_attrs_t *a);

/* A prefix in one FIB table */
typedef struct
{
  u32 fib_index;
  u32 path;		     /* best path, index into entries */
  u32 *mpaths;		     /* the paths in the FIB entry, best first: more
				than one with maximum-paths (BGP heap) */
  ip46_address_t *next_hops; /* their next hops, sorted, as installed */
} bgp_rib_fib_t;

/* An IPv4 unicast prefix: its paths, and where the best ones went */
typedef struct
{
  ip4_address_t prefix;
  u8 prefix_len;
  u32 *paths;	       /* indices into entries, one per source */
  bgp_rib_fib_t *fibs; /* one per table it is installed in */
  u32 best;	       /* path for the peers: index into entries, ~0: none */
  u8 has_best;	       /* best, or in a table (counted in n_best_routes) */

  /* Advertised to the peers: the source of that path decides who got it */
  u8 advertised;
  u8 adv_from_ibgp;
  u8 adv_wk;
  u32 adv_session_index;
  /* ADD-PATH send: the paths given to those peers (indices into entries;
   * the path ID is index + 1). Kept while a peer has ADD-PATH send. */
  u32 *adv_ids;
} bgp_rib_prefix_t;

/* TCP clients next to the BGP sessions (bgp_tcpc.c) */
#define BGP_TCPC_RTR	    1
#define BGP_TCPC_BMP	    2
#define BGP_TCPC_IDLE	    0
#define BGP_TCPC_CONNECTING 1
#define BGP_TCPC_UP	    2

/* RPKI origin validation state of a path (RFC 6811) */
#define BGP_RPKI_NOT_FOUND 0
#define BGP_RPKI_VALID	   1
#define BGP_RPKI_INVALID   2

/* A VRP: also the key of a cache's VRP set (mhash: zeroed, no padding
 * garbage). IPv4 in prefix, IPv6 (is_ip6) in prefix6. */
typedef struct
{
  ip4_address_t prefix;
  u32 asn;
  u8 len;
  u8 maxlen;
  u8 is_ip6;
  u8 pad;
  ip6_address_t prefix6;
} bgp_vrp_key_t;

typedef struct
{
  u32 asn;
  u8 maxlen;
} bgp_vrp_t;

typedef struct
{
  u8 kind;  /* BGP_TCPC_RTR / BMP */
  u8 state; /* BGP_TCPC_IDLE / CONNECTING / UP */
  u16 port;
  u16 connect_seq; /* which connect a connected event answers */
  ip46_address_t addr;
  u32 retry; /* s between connection attempts */
  session_handle_t handle;
  svm_fifo_t *rx_fifo, *tx_fifo;
  f64 retry_at, connect_at, up_since;
  u32 ups, downs;
  u64 rx_bytes, tx_bytes;
  u8 *rx, *tx, *last_error;

  /* RPKI-RTR cache (bgp_rpki.c) */
  u8 rtr_version, rtr_ver_seen, rtr_have_data, rtr_in_response;
  u8 rtr_waiting; /* a query without an answer yet */
  u16 rtr_session_id;
  u32 rtr_serial, rtr_refresh, rtr_retry_int, rtr_expire;
  f64 rtr_next_query, rtr_query_at, rtr_eod_at;
  u32 rtr_reset_queries, rtr_serial_queries, rtr_notifies, rtr_eods;
  u32 rtr_v6_seen;
  mhash_t rtr_vrps; /* bgp_vrp_key_t -> 1: in use while rtr_have_data */
  u8 rtr_need_full; /* the cache cannot continue from our serial */
  u8 rtr_full;	    /* a full set is coming in, into rtr_new */
  mhash_t rtr_new;

  /* BMP station (bgp_bmp.c) */
  u32 bmp_msgs[8]; /* sent, by message type */
  /* The table dump, while it runs: sessions (indices) still in it, the
   * table it is at, and the next pool index there */
  u32 *bmp_dump;
  u8 bmp_dump_table;
  u32 bmp_dump_next;
  f64 bmp_stats_at; /* next Statistics Reports */
} bgp_tcpc_t;

/* Route flap damping (bgp_damp.c): one (peer, prefix) */
typedef struct
{
  ip46_address_t peer;
  ip4_address_t prefix;
  u8 len;
  u8 suppressed;
  u32 flaps;
  f64 penalty;
  f64 updated; /* time of penalty */
} bgp_damp_t;

/* An IPv4 aggregate (bgp_agg.c) */
typedef struct
{
  ip4_address_t prefix;
  u8 len;
  u8 summary_only;
  u32 n_contrib; /* more specific prefixes with a best path */
} bgp_aggregate_t;

/* IPv6 unicast (bgp_rib6.c): one path per source */
typedef struct
{
  ip6_address_t prefix;
  u8 len;
  ip6_address_t nh;    /* global next hop (may be zero) */
  ip6_address_t nh_ll; /* link-local next hop (RFC 2545), or zero */
  u32 local_pref, med;
  u8 origin;
  u32 *as_path;
  u8 *pass_attrs;
  u8 wk;
  u8 confed_len; /* leading AS_CONFED_SEQUENCE ASNs in as_path */
  u8 as_set;	 /* the path had an AS_SET: 1 in its length */
  u8 local;	 /* bgp ipv6-unicast network */
  u8 nh_inside;	 /* the next hop is an address in the prefix */
  u8 nh_self;	 /* ... which only the route itself leads to */
  u8 stale;	 /* not re-sent yet: graceful restart, or Enhanced
		  * Route Refresh */
  u8 from_ibgp;
  u8 from_confed; /* from another member AS: internal (RFC 5065 5.3) */
  u8 best;
  u8 multipath;	     /* in the FIB with the best (maximum-paths) */
  u8 rpki;	     /* BGP_RPKI_* (RFC 6811) */
  u8 cluster_len;    /* CLUSTER_LIST length (RFC 4456) */
  u32 originator_id; /* ORIGINATOR_ID (network order), 0: none */
  u32 neighbor_as;
  u32 peer_bgp_id;
  ip46_address_t peer_addr;
  u32 session_index; /* ~0: local */
  u32 path_id;	     /* ADD-PATH (RFC 7911) path ID from the peer, else 0 */
  f64 timestamp;     /* when received, or last changed by the peer */
  f64 installed;     /* in the FIB since then, 0: not in it */
} bgp_rib6_path_t;

typedef struct
{
  ip6_address_t prefix;
  u8 len;
  u8 installed; /* in the main IPv6 table */
  u32 *paths;
  u32 best;	       /* ~0: none */
  ip6_address_t *inst; /* next hops in the FIB: global, link-local pairs */
  u32 *adv_ids;	       /* paths offered to ADD-PATH peers (ID: index + 1) */
} bgp_rib6_prefix_t;

typedef struct
{
  ip6_address_t prefix;
  u8 len;
  u8 pad[3];
} bgp_rib6_key_t;

/* BGP RIB Table */
typedef struct
{
  /* Hash table: key = (prefix << 8) | prefix_len, value = index in prefixes */
  uword *prefix_hash;

  bgp_rib_prefix_t *prefixes; /* pool */
  bgp_rib_entry_t *entries;   /* pool of paths */

  /* Statistics */
  u32 n_routes;	     /* paths */
  u32 n_best_routes; /* prefixes with a best path */
  /* FIB entries: a prefix counts once per table */
  u32 n_fib_installed;
} bgp_rib_table_t;
/* A key of TCP-MD5 or TCP-AO (bgp_auth.c) */
typedef enum
{
  BGP_TCP_KEY_HMAC_SHA_1_96,
  BGP_TCP_KEY_AES_128_CMAC_96,
  BGP_TCP_KEY_MD5,
  BGP_TCP_KEY_N_ALGS,
} bgp_tcp_key_alg_t;

#define BGP_TCP_KEY_MAX_LEN 80

typedef struct
{
  u8 alg; /* bgp_tcp_key_alg_t */
  u8 send_id, recv_id;
  u8 exclude_options;
  u8 *secret; /* never shown */
} bgp_tcp_key_t;

/* update-source: an address, or an interface (its first address of the
 * family). It is the source of the session and our address as next hop. */
typedef struct
{
  u32 sw_if_index;     /* ~0: none; or BGP_SOURCE_DELETED */
  ip46_address_t addr; /* when set, used in place of the interface */
} bgp_source_t;

/* The interface was deleted. Not its old index: VPP uses that again for the
 * next new interface. */
#define BGP_SOURCE_DELETED (~0 - 1)

/* BGP Peer Configuration */
typedef struct bgp_peer_config_t_
{
  ip46_address_t remote_addr;
  ip46_address_t local_addr;
  u32 local_as;
  u32 remote_as;
  u16 hold_time;
  u16 keepalive_time;
  u16 connect_retry_time;
  u32 sw_if_index;
  u8 enabled;
  u8 connection_mode; /* bgp_conn_mode_t */
  /* iBGP / eBGP behaviour (the peer is iBGP when its AS is our local AS) */
  u32 local_pref;      /* sent to iBGP peers; given to routes from eBGP
			* peers (their LOCAL_PREF is ignored) */
  u8 next_hop_self;    /* IPv4: advertise our address as next hop */
  u8 enforce_first_as; /* eBGP: leftmost AS must be the peer's AS */
  u8 allowas_in;       /* times our AS may appear in a received path */
  u8 afi_ipv4_unicast; /* address families offered in our OPEN */
  u8 afi_l2vpn_evpn;
  u8 afi_ipv6_unicast;	      /* IPv6 unicast (RFC 4760), off by default */
  u8 *shutdown_tx;	      /* RFC 9003 message we last sent (vec) */
  u32 gtsm_hops;	      /* RFC 5082, 0: off (bgp_gtsm.c) */
  u8 remove_private;	      /* eBGP out: 1 if all private, 2 all private */
  u8 local_as_dual;	      /* local-as: our real AS after it on output */
  u32 mrai;		      /* MinRouteAdvertisementInterval, s, 0: off */
  u8 local_as_prepend_in;     /* local-as: put it on received paths */
  bgp_tcp_key_t *tcp_keys;    /* one MD5 key, or TCP-AO keys, oldest first */
  u8 *shutdown_rx;	      /* ... and last received */
  u8 ext_nexthop;	      /* RFC 8950: offer IPv4 with IPv6 next hops */
  bgp_source_t update_source; /* local_addr, when set, takes precedence */
  u8 redistribute_flags;      /* BGP_REDISTRIBUTE_* */
  u8 soft_reconfig_inbound;   /* Store received routes for soft reconfiguration */
  u8 rr_client;		      /* route reflector client (RFC 4456) */
  u8 addpath_evpn;	      /* BGP_ADDPATH_* to offer for L2VPN EVPN */
  u8 addpath_ipv4;	      /* BGP_ADDPATH_* to offer for IPv4 unicast */
  u8 addpath_ipv6;	      /* BGP_ADDPATH_* to offer for IPv6 unicast */
  u32 group;		      /* peer group index + 1, 0: none
			       * (bgp_peer_group.c) */
  u8 dynamic;		      /* made by a listen range; goes with its session */
  u8 default_originate4;      /* send it 0.0.0.0/0 ourselves (bgp_redist.c) */
  u8 default_originate6;      /* send it ::/0 ourselves */
  u8 bfd;		      /* BFD to the peer (bgp_bfd.c) */
  u8 bfd_multiplier;	      /* default 3 */
  u32 bfd_interval_ms;	      /* tx and rx, default 300 */
  u8 gr_disabled;	      /* graceful restart off (on by default) */
  u16 gr_restart_time;	      /* advertised, s */
  u16 gr_stale_time;	      /* stale routes kept after the session is back */
  /* IPv4 filters (bgp_policy.c): list names, 0: none */
  /* Filters (bgp_policy.c): IPv4 and IPv6 unicast, out and in, by
   * bgp_policy_kind_t (never an as-path-list) */
  u8 *filters[2][2][4];
  u32 max_routes; /* EVPN routes accepted from this peer, 0 = no
		   * limit. Exceeding it: Cease/Max Prefixes
		   * (RFC 4486) unless max_routes_warning_only. */
  u8 max_routes_warning_only;
  u8 max_routes_warned;
  u32 max_ipv4_routes; /* IPv4 unicast paths accepted from this peer,
			* 0 = no limit; same rules as max_routes */
  u8 max_ipv4_warning_only;
  u8 max_ipv4_warned;
  u32 max_ipv6_routes; /* IPv6 unicast, likewise */
  u8 max_ipv6_warning_only;
  u8 max_ipv6_warned;
  bgp_peer_counters_t counters;
  /* Reconnect backoff (idle-hold time). Kept on the peer, not the
   * session, because a passive/collided peer gets a new session object on
   * every inbound connection. 0 => next fault uses BGP_IDLE_HOLD_INITIAL. */
  u32 idle_hold_time;
} bgp_peer_config_t;

/* A peer group: "bgp peer add" options and per-peer settings for its
 * members (bgp_peer_group.c) */
typedef struct
{
  u8 *name;
  u8 *options;	 /* "remote-as 65010 mode passive ..." */
  u8 **settings; /* "route-reflector-client on", ... */
  /* What a new member gets, IPv4 and IPv6, for "show bgp config"; 0: not
   * worked out yet (bgp_peer_group_base) */
  struct bgp_peer_config_t_ *base[2];
} bgp_peer_group_t;

/* Dynamic neighbors: connections from this prefix make members of a group */
typedef struct
{
  ip46_address_t prefix;
  u8 len;
  u8 is_ip6;
  u32 group;   /* peer group index + 1 */
  u32 limit;   /* dynamic members at most, 0: no limit */
  u32 refused; /* connections refused: limit, or a setting failed */
} bgp_listen_range_t;

/* A new dynamic neighbor whose group's settings are not applied yet */
typedef struct
{
  ip46_address_t addr;
  session_handle_t handle;
  void *accept_evt; /* for bgp_accept_evt */
} bgp_peer_pending_t;

/* BGP Session/Connection */
typedef struct bgp_session_t_
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* Session identification */
  u32 session_index;
  u32 thread_index;

  /* BGP FSM state */
  bgp_state_t state;
  bgp_conn_state_t conn_state;

  /* Peer information */
  ip46_address_t local_addr;
  ip46_address_t remote_addr;
  /* Our address as next hop (bgp_session_our_addresses) */
  ip4_address_t local_ip4;  /* 0: none */
  ip6_address_t source_ip6; /* update-source's, zero: see bgp_rib6_local_nh */
  u8 nh4_warned;
  u32 local_as;
  u32 remote_as;
  u32 remote_bgp_id;
  u32 local_bgp_id;

  /* VPP session handles. The fifos are kept so the BGP thread never needs to
   * read the owning worker's session pool (see bgp_session.c). */
  session_handle_t vpp_session_handle;
  svm_fifo_t *rx_fifo;
  svm_fifo_t *tx_fifo;
  u32 sw_if_index;

  /* Timers */
  u16 hold_time;
  u16 keepalive_time;
  u16 connect_retry_time;
  f64 last_keepalive_sent;
  f64 last_msg_received;
  f64 connect_retry_timer;
  f64 last_connect_attempt;
  f64 established_time; /* When session entered ESTABLISHED state */
  f64 state_since;	/* When session entered its current state */
  f64 hold_timer;	/* Hold timer deadline (0 = stopped). Armed in
			 * OpenSent / passive Active (BGP_HOLD_TIME_INITIAL),
			 * OpenConfirm and Established (negotiated hold
			 * time, restarted on every received message). */
  u8 last_error_code;	/* Last NOTIFICATION sent or received (0 = none) */
  u8 last_error_subcode;
  u32 timer_handle;

  /* Copied from the peer config (bgp_session_apply_peer_config). */
  u32 local_pref;
  u8 next_hop_self;
  u8 enforce_first_as;
  u8 allowas_in;
  bgp_source_t update_source;

  /* Capabilities negotiated on the current connection (reset on Idle). */
  u8 mp_reach_ipv4_unicast; /* Peer supports IPv4 unicast */
  u8 mp_reach_ipv6_unicast;
  u8 mp_evpn;		 /* Peer supports L2VPN EVPN */
  u8 peer_route_refresh; /* Peer advertised Route Refresh */
  u8 peer_enhanced_rr;	 /* Both sides support Enhanced Route Refresh */
  u8 as4;		 /* 4-octet AS negotiated (RFC 6793) */
  u32 peer_as4;		 /* the AS in the peer's capability */
  u8 addpath_rx_evpn;	 /* EVPN NLRI from the peer carry a path ID */
  u8 addpath_tx_evpn;	 /* EVPN NLRI we send carry a path ID */
  u8 peer_addpath_evpn;	 /* Peer's ADD-PATH flags for EVPN (for show) */
  u8 local_addpath_evpn; /* ADD-PATH flags we offered for EVPN */
  u8 peer_ext_nh;	 /* the peer's OPEN offered RFC 8950 for IPv4 */
  u8 ext_msg;		 /* RFC 8654: both offered extended messages */
  /* BMP (bgp_bmp.c): the OPENs for Peer Up; why the session went down */
  u8 *bmp_open_tx, *bmp_open_rx;
  u8 bmp_down_reason;
  u8 *bmp_down_pdu;
  /* Update batching (bgp_rib_advertise_all): one UPDATE for the prefixes
   * that share their path attributes */
  u8 batching;
  u8 *batch_attrs, *batch_nlri;
  /* MRAI (RFC 4271 9.2.1.1): at most one advertisement of a prefix per
   * mrai seconds; the latest state is sent when the interval ends */
  u32 mrai;
  uword *mrai_last;    /* prefix key -> time of the last one, ms */
  uword *mrai_pending; /* prefix key -> 1: held back */
  u8 ext_nh;	       /* IPv4 NLRI may have IPv6 next hops */
  u8 addpath_rx_ipv4;  /* IPv4 NLRI from the peer carry a path ID */
  u8 addpath_tx_ipv4;  /* IPv4 NLRI we send carry a path ID: all paths */
  u8 peer_addpath_ipv4;
  u8 local_addpath_ipv4;
  u8 addpath_rx_ipv6; /* IPv6 NLRI from the peer carry a path ID */
  u8 addpath_tx_ipv6; /* IPv6 NLRI we send carry a path ID: all paths */
  u8 peer_addpath_ipv6;
  u8 local_addpath_ipv6;

  /* IPv4 unicast Adj-RIB-In: received routes before policy, kept only when
   * soft-reconfiguration inbound is enabled. Pool and hash live in the BGP
   * heap. EVPN routes are always kept, in bm->evpn_rib. */
  bgp_rib_entry_t *adj_rib_in; /* Pool of received routes */
  uword *adj_rib_in_hash;      /* (prefix << 8 | len) -> pool index */
  /* IPv6 unicast Adj-RIB-In, the same way (bgp_rib6.c): received paths
   * before policy. Key: bgp_rib6_adj_key_t. */
  bgp_rib6_path_t *adj_rib_in6;
  mhash_t adj_rib_in6_hash;
  u8 adj_rib_in6_ready;

  /* RX/TX buffers */
  u8 *rx_buffer;
  u32 rx_buffer_len;
  /* Bytes that did not fit in the tx fifo, sent in order as TCP drains it
   * (bgp_session_tx_flush). Global heap, like rx_buffer. */
  u8 *tx_pending;
  u32 tx_pending_off; /* first byte of tx_pending not yet sent */
  /* BFD (bgp_bfd.c) */
  u8 bfd_state;	       /* BGP_BFD_* */
  u8 bfd_stop;	       /* being turned off: bgp_bfd_stop_step */
  f64 bfd_stop_at;     /* its next step */
  u8 bfd_owned;	       /* we created the BFD session */
  u8 bfd_multihop;     /* RFC 5883: the peer is not on a connected network */
  u32 bfd_sw_if_index; /* ~0: multihop */
  ip46_address_t bfd_local;
  u32 bfd_downs;     /* BGP session closed by BFD */
  f64 bfd_started;   /* when our BFD session was created */
  u8 rx_update_seen; /* an UPDATE arrived on this connection */
  /* Graceful restart (bgp_gr.c) */
  u8 peer_gr;	    /* the peer's OPEN had the capability */
  u8 peer_gr_afis;  /* AFI/SAFIs it lists (BGP_GR_*) */
  u8 peer_gr_fwd;   /* ... with the Forwarding State bit */
  u16 peer_gr_time; /* its restart time, s */
  u8 notified;	    /* a NOTIFICATION was sent or received on this
		       connection */
  u8 gr_graceful;   /* set by bgp_session_stop: the close may be a
		       restart of the peer */
  u8 gr_stale;	    /* AFI/SAFIs whose routes are kept as stale */
  f64 gr_deadline;  /* restart or stale-path time ends */
  u32 gr_restarts;
  /* Long-lived graceful restart (RFC 9494, IPv4 unicast) */
  u8 peer_llgr; /* the peer's OPEN had the capability */
  u8 peer_llgr_afis, peer_llgr_fwd;
  u32 peer_llst[2];  /* its long-lived stale times, s: IPv4, IPv6 */
  u8 gr_llgr_ok;     /* BGP_GR_*: may go long-lived in this restart */
  u8 gr_llgr_active; /* BGP_GR_*: the stale routes are LLGR_STALE */
  u32 gr_llst[2];
  f64 gr_ll_end[2]; /* when they go */
  u8 tx_overflow;   /* backlog over BGP_TX_BACKLOG_MAX: reset by
		     * bgp-process (not from inside a send loop) */
  u64 tx_backlog_peak;

} bgp_session_t;

/* BGP Announced Prefix (IPv4 Unicast) */
typedef struct
{
  ip4_address_t prefix;
  u8 prefix_len;
  ip4_address_t next_hop;
  u32 local_pref;
  u8 origin;
  u32 table_id;	 /* routing table it belongs to (bgp_ipv4_table_t) */
  u8 advertised; /* sent to the peers */
  u8 redist;	 /* BGP_REDISTRIBUTE_*: a connected or static route, only for
		  * the peers that asked for them (bgp_redist.c); 0: for all */
} bgp_prefix_t;

/* A subnet of an interface address */
typedef struct
{
  ip4_address_t prefix;
  u32 table_id;
  u8 len;
} bgp_connected_t;

/* A static route in VPP's FIB, and what the tables had at the last walk */
typedef struct
{
  ip4_address_t prefix;
  u8 len;
  u8 usable; /* active, and forwards packets or drops them on purpose */
  u32 fib_index;
  u32 table_id;
} bgp_static_t;

typedef struct
{
  u32 fib_index;
  u32 table_id;
  u32 n_cli, n_api;
} bgp_static_table_t;

/* Policy of a routing table for IPv4 unicast (bgp ipv4-unicast table). Table
 * 0, the main table, always has one. */
typedef struct
{
  u32 table_id;
  u32 fib_index;      /* we hold a lock on the table */
  u8 *route_map_name; /* import and export route targets; NULL (main table
		       * only): import every route, export no RT */
  u8 install;	      /* put imported routes in the table */
  u8 advertise;	      /* tell the peers: our prefixes in this table, and
		       * routes of other peers imported into it */
} bgp_ipv4_table_t;

/* EVPN MAC/IP Advertisement Route (Type 2) */
typedef struct
{
  u8 route_type; /* BGP_EVPN_MAC_IP_ADVERTISEMENT */
  u32 rd_hi;	 /* Route Distinguisher high 32 bits */
  u32 rd_lo;	 /* Route Distinguisher low 32 bits */
  u8 esi[10];	 /* Ethernet Segment Identifier */
  u32 ethernet_tag;
  u8 mac_addr[6];
  u8 mac_len; /* MAC address length in bits (48) */
  u8 ip_len;  /* IP address length (0, 32, or 128) */
  ip46_address_t ip_addr;
  u32 mpls_label; /* MPLS Label1 */
  u32 vni;	  /* VXLAN Network Identifier */
  ip4_address_t next_hop;
  u32 local_pref;
  u8 origin;
  u32 mobility_seq; /* MAC Mobility sequence, sent when > 0 */
  u8 learned;	    /* from local MAC learning (withdrawn when it ages out) */
  u8 static_mac;    /* from a static L2 FIB entry: only to the peers with
		     * redistribute static */
  u8 yielded;	    /* a remote path for the MAC wins (MAC Mobility): not
		     * announced */
} bgp_evpn_mac_ip_route_t;

/* EVPN Inclusive Multicast Route (Type 3) */
typedef struct
{
  u8 route_type; /* BGP_EVPN_INCLUSIVE_MULTICAST */
  u32 rd_hi;
  u32 rd_lo;
  u32 ethernet_tag;
  u8 ip_len;
  ip4_address_t originating_router_ip;
  u32 vni;
  ip4_address_t next_hop;
  u32 local_pref;
  u8 origin;
} bgp_evpn_imet_route_t;

/* EVPN Ethernet Auto-Discovery Route (Type 1). Per-ES when ethernet_tag is
 * BGP_EVPN_MAX_ET (vni 0: carries the RTs of every VNI on the ES), per-EVI
 * otherwise (vni set). */
typedef struct
{
  u8 route_type;
  u32 rd_hi;
  u32 rd_lo;
  u8 esi[10];
  u32 ethernet_tag;
  u32 vni;
  u8 single_active;
  ip4_address_t next_hop;
  u32 rts_hash; /* of the route targets it was announced with */
} bgp_evpn_ad_route_t;

/* EVPN Ethernet Segment Route (Type 4) */
typedef struct
{
  u8 route_type;
  u32 rd_hi;
  u32 rd_lo;
  u8 esi[10];
  ip4_address_t originating_ip;
  ip4_address_t next_hop;
  bgp_evpn_df_t df;
} bgp_evpn_es_route_t;

/* EVPN IP Prefix Route (Type 5, RFC 9136), interface-less model: the
 * router MAC extended community carries our BVI MAC. */
typedef struct
{
  u8 route_type;
  u32 rd_hi;
  u32 rd_lo;
  u8 esi[10];
  u32 ethernet_tag;
  u8 is_ip6; /* prefix and gw */
  ip46_address_t prefix;
  u8 prefix_len;
  ip46_address_t gw;
  u32 vni; /* L3VNI */
  u8 rmac[6];
  ip4_address_t next_hop;
} bgp_evpn_prefix_route_t;

/* Generic EVPN Route */
typedef struct
{
  u8 route_type;
  union
  {
    bgp_evpn_mac_ip_route_t mac_ip;
    bgp_evpn_imet_route_t imet;
    bgp_evpn_ad_route_t ad;
    bgp_evpn_es_route_t es;
    bgp_evpn_prefix_route_t prefix;
  };
} bgp_evpn_route_t;

/* EVPN route-map: the route targets of the VNIs that reference it
 * (bgp l2vpn evpn route-map <name> route-target <rt> [import|export|both]). */
typedef struct
{
  u8 *name;			   /* Route map name */
  u32 seq;			   /* Sequence number */
  bgp_ext_community_t *rt_list;	   /* Export route targets */
  bgp_ext_community_t *import_rts; /* Import route targets */
} bgp_evpn_route_map_t;

/* VNI to Bridge Domain Mapping */
typedef struct
{
  u32 vni;			 /* VXLAN VNI; with MPLS, only a name */
  u32 bd_id;			 /* Bridge domain ID */
  u8 *route_map_name;		 /* EVPN route-map (by name; may not exist yet) */
  u32 originating_if_index;	 /* Loopback interface index (~0 if not set) */
  u8 is_l3vni;			 /* L3VNI for Type 5 routes (symmetric IRB) */
  u32 bvi_sw_if_index;		 /* L3VNI: BVI of the bridge domain; its IPv4 FIB
				  * table is the VRF */
  ip4_address_t last_local_vtep; /* to notice an originator address change */
  u8 mpls;			 /* EVPN over MPLS (RFC 7432), not VXLAN */
  u32 label;			 /* MPLS: the label we advertise and receive on */
  u32 bd_index;			 /* the bridge domain as last seen, ~0: none */
  u32 bvi_fib_index;		 /* L3VNI: table of the BVI as last seen, ~0: no BVI */
  u32 bvi_fib_index6;		 /* the same, IPv6 */
  u8 bd_absent;			 /* no bridge domain or BVI: our routes are withdrawn */
  u8 arp_suppress;		 /* ARP/ND suppression from Type 2 MAC/IP routes */
} bgp_vni_bd_map_t;

/* A local Ethernet Segment attachment: this PE is multihomed to a CE on
 * sw_if_index (RFC 7432 section 8, RFC 8365 section 8). One attachment per
 * interface; the same ESI may be configured on several interfaces (for
 * example one per VLAN subinterface), each in its own bridge domain. */
typedef struct
{
  u8 esi[10];
  u32 sw_if_index;
  u8 single_active;
  u32 bd_index;		  /* bridge domain of sw_if_index (~0 if none) */
  u32 vni;		  /* VNI of that bridge domain (0 if none) */
  f64 df_hold_until;	  /* DF election wait timer (RFC 7432 8.5: 3s) */
  u8 is_df;		  /* this PE forwards BUM to the CE (read by workers) */
  bgp_evpn_df_t df;	  /* ours; the same on every attachment of the ESI */
  u8 df_alg_used;	  /* modulo when the members do not agree */
  ip4_address_t *members; /* ES members incl. us, ascending */
  u8 *peer_tunnel;	  /* by sw_if_index: tunnel to another ES member */
} bgp_evpn_es_t;

/* ---------------------------------------------------------------------------
 * EVPN receive path (bgp_evpn_rib.c, bgp_l2_mac.c)
 *
 * Every EVPN route received from a peer is stored in the EVPN Adj-RIB-In
 * (bm->evpn_rib), keyed per RFC 7432 / RFC 7911 by (peer, path ID, route
 * type, RD, Ethernet tag, MAC, IP) for Type 2 and (peer, path ID, type 3, RD,
 * Ethernet tag, originating IP) for Type 3. The dataplane is then derived
 * from that table, not from individual UPDATEs:
 *
 *   - Each (VNI, MAC) is programmed from the best imported Type 2 route for
 *     it: highest MAC Mobility sequence, then lowest VTEP address
 *     (RFC 7432 section 15). Removing one route re-selects from the rest.
 *   - A VXLAN tunnel for (VNI, remote VTEP) exists while an imported Type 3
 *     route or a programmed MAC needs it.
 *
 * Route changes and config changes only mark keys dirty; the bgp-evpn-l2
 * process node recomputes those keys and applies the difference.
 * ------------------------------------------------------------------------- */

/* Encapsulation communities of a route (RFC 9012 tunnel types) */
#define BGP_EVPN_TUNNEL_TYPE_VXLAN 8
#define BGP_EVPN_TUNNEL_TYPE_MPLS  10
#define BGP_EVPN_ENCAP_VXLAN	   1
#define BGP_EVPN_ENCAP_MPLS	   2
#define BGP_EVPN_ENCAP_OTHER	   4

/* EVPN Adj-RIB-In key. Fixed size and zero padded: an mhash key, which can't be
 * longer than 64 bytes. mac and esi share their place: look at route_type. */
typedef struct
{
  ip46_address_t peer; /* Advertising peer */
  u32 path_id;	       /* ADD-PATH path identifier (0 without ADD-PATH) */
  u8 route_type;       /* 1..5 */
  u8 ip_len;	       /* address family size: 0/32/128 */
  u8 prefix_len;       /* Type 5 */
  u8 pad;
  u32 ethernet_tag;
  u8 rd[8];
  u8 ip[16]; /* Type 2 IP, Type 3/4 originating IP, Type 5 prefix */
  union
  {
    u8 mac[6];	/* Type 2 */
    u8 esi[10]; /* Type 1 and 4 (part of their key) */
  };
  u8 pad2[2];
} bgp_evpn_rib_key_t;

STATIC_ASSERT_SIZEOF (bgp_evpn_rib_key_t, 64);

typedef struct
{
  bgp_evpn_rib_key_t key;

  /* Attributes */
  u32 vni;	      /* VNI here (bgp_evpn_rib_resolve), 0: none */
  ip4_address_t vtep; /* BGP next hop: remote VTEP */
  u32 mobility_seq;   /* MAC Mobility sequence (0 if absent) */
  u8 sticky;	      /* MAC Mobility sticky/static flag */
  u8 esi[10];	      /* ESI (Type 1/2/4/5) */
  u32 label;	      /* 3-octet label field (Type 3: PMSI) */
  u8 has_label;	      /* Type 3: it had a PMSI Tunnel attribute */
  u8 encaps;	      /* BGP_EVPN_ENCAP_* in its communities, 0: none */
  u8 mpls;	      /* an MPLS label: the VNI is from the RTs */
  u8 esi_label_flags; /* Type 1 per-ES: ESI Label flags (single-active) */
  bgp_evpn_df_t df;   /* Type 4: DF Election community, 0 without one */
  u8 has_rmac;
  u8 rmac[6];		    /* Types 2 and 5: router MAC extended community */
  u8 has_label2;	    /* Type 2: a second label, the L3VNI (RFC 9135) */
  u32 label2;		    /* Type 2 Label2 (raw 24 bits) */
  ip46_address_t gw;	    /* Type 5 gateway IP (bgp_evpn_rib_gateway) */
  u8 stale;		    /* Awaiting an Enhanced Route Refresh */
  bgp_ext_community_t *rts; /* Route targets */
  u8 *nlri;		    /* as received, without the path ID (for BMP) */
  u32 attrs;		    /* bgp_evpn_rib.attrs index + 1, 0: none */
  f64 timestamp;	    /* when received, or last changed by the peer */

  /* Index chains: entries sharing (vni, mac) or (vni, vtep). ~0 ends. */
  u32 next_same_key;
  /* Type 2 with an L3VNI: entries sharing (L3VNI, IP), the host routes */
  u32 next_same_host;
} bgp_evpn_rib_entry_t;

/* The path attributes of EVPN routes as received, one copy for all routes
 * that have the same (for BMP). MP_REACH_NLRI is the last one and ends where
 * its NLRI goes: up to there it is the same for all routes of a VTEP. */
typedef struct
{
  u8 *data;	  /* the attributes, then 1 if AS_PATH has 4-octet ASNs */
  u32 mp_len_off; /* where the (2-octet) length of MP_REACH_NLRI is */
  u32 refs;
} bgp_evpn_attrs_t;

typedef struct
{
  /* All in the main heap, not the BGP heap: mhash lookups allocate
   * per-thread scratch keys, which must be freed on the heap they came from. */
  bgp_evpn_rib_entry_t *entries; /* pool */
  mhash_t by_key;		 /* bgp_evpn_rib_key_t -> entry index */
  mhash_t by_mac;		 /* {vni, mac} -> first Type 2 entry */
  mhash_t by_imet;		 /* {vni, vtep} -> first Type 3 entry */
  mhash_t by_prefix;		 /* {vni, prefix, len} -> first Type 5 */
  mhash_t by_host;		 /* {L3VNI, IP, 32|128} -> first Type 2 */
  mhash_t by_esi;		 /* esi[10] -> first Type 1 or 4 entry */
  bgp_evpn_attrs_t *attrs;	 /* pool */
  uword *attrs_by_data;		 /* bgp_evpn_attrs_t.data -> index */
  u8 initialized;
} bgp_evpn_rib_t;

/* Key of the per-VNI indices and of the programmed state. Always zeroed
 * before use: it is hashed and compared as bytes. */
#define BGP_EVPN_KEY_MAC    2
#define BGP_EVPN_KEY_VTEP   3
#define BGP_EVPN_KEY_PREFIX 5
typedef struct
{
  u32 vni;
  u32 kind; /* BGP_EVPN_KEY_* */
  union
  {
    u8 mac[8];
    struct
    {
      ip4_address_t vtep;
      u32 label; /* MPLS: the remote PE's, 0: VXLAN */
    };
    struct
    {
      u8 addr[16]; /* IPv4: the first 4 bytes */
      u8 len;
      u8 is_ip6;
      u8 pad[2];
    } pfx;
  };
} bgp_evpn_l2_key_t;

/* How to reach a remote PE: its address, and with MPLS the label */
typedef struct
{
  ip4_address_t addr;
  u32 label;	     /* 0: VXLAN */
  ip46_address_t gw; /* Type 5 with a gateway IP: this, and no address */
  f64 installed;     /* what uses it is in the FIB since then, 0: is not */
} bgp_evpn_nh_t;

/* Programmed VXLAN or MPLS tunnel to a remote VTEP for one VNI. */
typedef struct
{
  u32 vni;
  u32 label;		     /* MPLS: label the PE advertised, 0: VXLAN */
  ip4_address_t remote_vtep; /* Tunnel destination (peer next-hop / VTEP) */
  ip4_address_t local_vtep;  /* Tunnel source (our originator IP) */
  u32 bd_id;		     /* Bridge domain ID this tunnel joined */
  u32 bd_index;		     /* Bridge domain index */
  u32 sw_if_index;	     /* tunnel interface */
  u32 mac_refs;		     /* # of programmed MACs on this tunnel */
  u8 imet;		     /* An imported Type 3 route wants this tunnel */
  u32 l3_refs;		     /* # of programmed Type 5 paths via this VTEP */
  u8 rmac[6];		     /* L3VNI: remote router MAC (neighbor + L2FIB) */
  u8 adopted;		     /* Tunnel existed already (e.g. made by the
			      * dataplane agent): never deleted by BGP */
  u8 bd_set_by_bgp;	     /* BGP put it in the bridge domain */
  f64 installed;	     /* programmed at */
  f64 flood_since;	     /* in the flood list since then, with imet */
} bgp_evpn_remote_vtep_t;

/* An IP address of a remote MAC, in the bridge domain's ARP/ND table */
typedef struct
{
  ip46_address_t ip;
  u8 is_ip6;
} bgp_evpn_mac_ip_t;

/* A remote MAC programmed into the L2 FIB. */
typedef struct
{
  u32 vni;
  u8 mac[6];
  bgp_evpn_mac_ip_t *ips; /* ARP/ND suppression: its IPs we programmed */
  ip4_address_t remote_vtep;
  u32 label; /* MPLS: of the tunnel, 0: VXLAN */
  u32 bd_index;
  u32 sw_if_index;
  u8 on_local_es; /* programmed on a local ES attachment (MAC sync) */
  u8 sticky;	  /* a static entry: local learning cannot move it */
  f64 installed;  /* programmed, or last moved, at */
} bgp_evpn_remote_mac_t;

/* A MAC learned on a local (non-tunnel) port of a VNI's bridge domain and
 * advertised by us (bgp_l2_mac.c scanner). */
typedef struct
{
  bgp_evpn_l2_key_t key;
  u32 epoch;	   /* scan that last saw it */
  u32 seq;	   /* MAC Mobility sequence we advertise */
  u32 sw_if_index; /* local port */
  u8 is_static;	   /* a static L2 FIB entry (l2fib add ... static) */
  u8 yielded;	   /* as in its route */
} bgp_evpn_local_mac_t;

/* A MAC whose MAC Mobility sequence went up (RFC 7432 15.1): its moves in
 * the current window. More than dup_max_moves in dup_time seconds: a
 * duplicate, frozen until cleared. */
typedef struct
{
  bgp_evpn_l2_key_t key;
  u32 last_seq;	 /* highest sequence seen, ours or a remote one */
  u32 moves;	 /* in the window */
  f64 since;	 /* window start */
  f64 frozen_at; /* 0: not frozen */
} bgp_evpn_dup_mac_t;

/* A programmed Type 5 prefix: one FIB path per remote VTEP (ECMP). */
typedef struct
{
  u32 vni;
  ip46_address_t prefix;
  u8 prefix_len;
  u8 is_ip6;
  u32 fib_index; /* the BVI's VRF of the prefix's family */
  u32 bvi_sw_if_index;
  u8 mpls;	      /* labelled paths, no tunnel */
  bgp_evpn_nh_t *nhs; /* VTEPs with a FIB path */
} bgp_evpn_remote_prefix_t;

/* A label we receive EVPN traffic on (bgp_evpn_mpls.c) */
typedef struct
{
  u32 vni;
  u32 label;
  u8 is_l3vni;
  u32 bd_index;	   /* layer 2 VNI */
  u32 sw_if_index; /* layer 2 VNI: receive interface in the BD, else ~0 */
  u32 fib_index;   /* L3VNI: the VRF */
} bgp_evpn_mpls_rx_t;

/* Work for the bgp-evpn-l2 node: keys whose programming must be recomputed. */
typedef enum
{
  BGP_EVPN_L2_OP_KEY = 0,    /* recompute one bgp_evpn_l2_key_t */
  BGP_EVPN_L2_OP_ESI,	     /* ES routes changed: MACs on it, DF */
  BGP_EVPN_L2_OP_RESYNC_ALL, /* config changed: recompute everything */
} bgp_evpn_l2_op_type_t;

typedef struct
{
  bgp_evpn_l2_op_type_t op;
  bgp_evpn_l2_key_t key; /* KEY ops */
  u8 esi[10];		 /* ESI ops */
} bgp_evpn_l2_op_t;

/* BGP Worker Thread */
typedef struct
{
  bgp_session_t *session_pool;
  svm_msg_q_t *vpp_event_queue; /**< Session layer worker mq */
} bgp_worker_t;

/* BGP Main Structure */
/* TTL security of an IPv6 peer */
typedef struct
{
  ip6_address_t addr;
  u8 min_ttl;
} bgp_gtsm6_t;

typedef struct
{
  /* API message ID base */
  u16 msg_id_base;

  /* Dedicated heap backing BGP session and route allocations (per-worker
   * session pools, the RIB entry pool + prefix hash, and per-session
   * adj-RIB-in pools). Lets us account BGP memory utilization independently
   * of the global VPP heap. See bgp_mem_push_heap / "show bgp memory". */
  clib_mem_heap_t *mheap;

  /* VPP application index */
  u32 app_index;

  /* Listener handle */
  session_handle_t listener_handles[2]; /* IPv4, IPv6 */

  /* VPP session handle -> BGP_REF of the attached bgp_session. BGP thread
   * only. A transport event whose handle is not here is ignored. */
  uword *session_by_handle;

  /* Worker threads */
  bgp_worker_t *wrk;

  /* Global BGP configuration */
  u32 local_as;
  u32 router_id;
  u32 cluster_id; /* route reflection (network order), 0: router-id */

  /* Peer configurations */
  bgp_peer_config_t *peers;
  bgp_peer_group_t *peer_groups;	  /* bgp_peer_group.c */
  bgp_listen_range_t *listen_ranges;	  /* dynamic neighbors */
  bgp_peer_pending_t *peer_group_pending; /* their settings, in bgp-process */

  /* Listener session */

  /* Announced prefixes */
  bgp_prefix_t *prefix_pool;
  uword *prefix_by_key;	      /* prefix and length -> index in prefix_pool */
  bgp_connected_t *connected; /* redistribute connected (bgp_redist.c) */
  bgp_static_t *statics;      /* redistribute static */
  bgp_static_table_t *static_tables;
  u8 redist_dirty; /* prefix_pool changed */

  /* Announced EVPN routes */
  bgp_evpn_route_t *evpn_route_pool;
  uword *evpn_rd_by_vni; /* bgp_evpn_rd_number */
  uword *evpn_rd_used;	 /* bitmap: the numbers taken */

  /* EVPN Route maps (for route targets) */
  bgp_evpn_route_map_t *evpn_route_maps;

  /* VNI to Bridge Domain mappings */
  bgp_vni_bd_map_t *vni_bd_maps;

  /* EVPN Adj-RIB-In: every received EVPN route, per peer and path ID. */
  bgp_evpn_rib_t evpn_rib;

  /* EVPN programmed state: tunnels and remote MACs, pools (global heap)
   * indexed by bgp_evpn_l2_key_t. */
  bgp_evpn_remote_vtep_t *evpn_remote_vteps;
  bgp_evpn_remote_mac_t *evpn_remote_macs;
  bgp_evpn_remote_prefix_t *evpn_remote_prefixes;
  mhash_t evpn_vtep_by_key;
  mhash_t evpn_mac_by_key;
  mhash_t evpn_prefix_by_key;
  u8 *evpn_tunnel_by_sw_if_index;	 /* 1 = a BGP-programmed tunnel, or an MPLS
					  * receive interface */
  bgp_evpn_mpls_rx_t *evpn_mpls_rx;	 /* pool */
  u32 evpn_mpls_fib_index;		 /* MPLS table 0, ~0: not used */
  u32 evpn_mpls_no_lsp;			 /* tunnels and prefixes without an LSP */
  u8 evpn_retry;			 /* something could not be programmed */
  bgp_evpn_local_mac_t *evpn_local_macs; /* pool */
  mhash_t evpn_local_mac_by_key;
  bgp_evpn_dup_mac_t *evpn_dup_macs; /* pool: duplicate MAC detection */
  mhash_t evpn_dup_mac_by_key;
  u32 evpn_dup_max_moves; /* BGP_EVPN_DUP_* */
  u32 evpn_dup_time;	  /* s */
  u8 evpn_dup_off;
  u64 evpn_dup_frozen_total;
  u64 evpn_own_vtep_refused; /* EVPN next hops that were our own VTEP */
  u32 evpn_scan_epoch;
  fib_source_t evpn_fib_source; /* "bgp-evpn": Type 5 routes */

  /* Memory guard rails and route accounting (bgp_evpn_limits.c) */
  bgp_limits_t limits;
  bgp_evpn_vni_count_t *evpn_vni_counts; /* pool */
  uword *evpn_vni_count_by_vni;
  u64 evpn_dropped[BGP_DROP_N_REASONS]; /* cumulative, all peers */
  u64 evpn_dropped_reported;		/* total at the last drop event */
  u8 evpn_last_drop_reason;
  f64 evpn_drop_last_event;
  u64 evpn_tunnels_refused; /* cumulative */
  u8 evpn_tunnels_blocked;  /* refused since the last resync */
  u8 mem_low;		    /* sampled by bgp-process */
  u64 mem_free;		    /* main heap free bytes (sampled) */
  u32 mem_sampled_routes;   /* EVPN routes at that sample */
  u8 memory_refresh_wanted;
  /* IPv4 next hops (bgp_rib.c), main heap */
  bgp_nh_t *nhs; /* pool */
  uword *nh_by_addr;
  /* IPv4 unicast (bgp_evpn_limits.c) */
  u64 ipv4_dropped[BGP_DROP_N_REASONS]; /* cumulative, all peers */
  f64 ipv4_drop_last_event;
  u8 ipv4_refresh_wanted;
  u64 ipv6_dropped[BGP_DROP_N_REASONS];
  f64 ipv6_drop_last_event;
  u8 ipv6_refresh_wanted;
  /* BGP heap: size, and free space sampled every 5 s and after every
   * 4096 unicast paths added or removed */
  u64 heap_size; /* 0: BGP_MEM_HEAP_SIZE */
  u64 bgp_heap_free;
  u8 bgp_heap_low;
  u64 bgp_heap_reserve; /* free space needed to accept new routes */
  u32 bgp_heap_sampled_routes;
  u32 *stat_global;		     /* global gauges */
  vlib_log_class_t limits_log_class; /* "bgp/limits": drop events */
  vlib_log_class_t mpls_log_class;   /* "bgp/mpls": no LSP to a PE */

  /* Startup configuration (bgp_config.c): CLI lines from startup.conf */
  u8 **startup_lines;
  u8 **startup_status;	     /* per line: "applied", "pending", error text */
  uword *startup_gate;	     /* bitmap: lines that "bgp enable" waits for */
  f64 startup_retry_timeout; /* s, BGP_STARTUP_RETRY_DEFAULT */

  /* Local Ethernet Segments (pool) and the ES of each attachment interface,
   * read per packet by the bgp-evpn-es-filter node. */
  bgp_evpn_es_t *evpn_es;
  u32 *evpn_es_by_sw_if_index;

  /* Keys to recompute, drained by the bgp-evpn-l2 process node. */
  bgp_evpn_l2_op_t *evpn_l2_ops;
  clib_spinlock_t evpn_l2_lock;

  /* EVPN auto route-target sync.
   * When enabled, the plugin automatically derives import/export route
   * targets for every VXLAN VNI we are joined towards (i.e. every entry in
   * vni_bd_maps) using the template AS:<VNI>. This removes the need to
   * hand-configure a route-map per VNI. */
  /* VXLAN dataplane: only when vxlan_plugin.so is loaded and exports its
   * tunnel API. Without it the routes of VXLAN VNIs are exchanged and stored,
   * not programmed; MPLS VNIs work (MPLS is in libvnet). Set once in
   * bgp_init. */
  u8 evpn_dataplane;
  u8 evpn_auto_rt_import; /* Auto RT <AS>:<VNI> is in each VNI's import set
			   * (default on) */
  u8 evpn_import_any;	  /* import-policy any: no route-target check */
  u8 evpn_auto_rt_any_as; /* auto-RT import matches <any AS>:<VNI> */
  u8 evpn_auto_rt_export; /* Auto-derive & attach export RT for joined VNIs */
  u32 evpn_auto_rt_as;	  /* AS used in the RT template; 0 => use local_as */

  /* BGP RIB (Routing Information Base) */
  bgp_rib_table_t rib_table;

  fib_source_t ipv4_fib_source; /* of the IPv4 unicast routes we install */
  uword *gtsm_min_ttl;		/* GTSM: peer address -> minimum TTL */
  bgp_gtsm6_t *gtsm6;		/* ... of the IPv6 peers */
  u32 confed_id;		/* RFC 5065 confederation identifier, 0: none */
  bgp_aggregate_t *aggregates;
  /* TCP clients (bgp_tcpc.c): RPKI caches, BMP stations */
  bgp_tcpc_t *tcpcs;
  uword *tcpc_by_handle;
  u32 tcpc_app_index;
  /* Inbound connections refused because they are not from a known peer
   * (bgp_session.c): counted on the worker that accepts, logged in a summary
   * at most once a minute by bgp-process */
  u64 refused_n;
  u64 refused_logged_n;
  f64 refused_logged_at;
  ip46_address_t refused_last_addr;
  u8 refused_last_reason; /* BGP_REFUSED_* */
  /* RPKI (bgp_rpki.c) */
  bgp_vrp_key_t *rpki_static;
  uword *vrp_index;   /* (prefix << 8 | len) -> index in vrp_lists */
  mhash_t vrp6_index; /* IPv6 (prefix, len) -> index in vrp_lists */
  u8 vrp6_ready;
  bgp_vrp_t **vrp_lists; /* vec of bgp_vrp_t vecs */
  u32 n_vrps;
  u8 rpki_reject_invalid;
  /* Route flap damping (bgp_damp.c) */
  u8 damp_enabled, damp_hash_init;
  u32 damp_half_life, damp_reuse, damp_suppress, damp_max_suppress;
  u32 damp_n_suppressed;
  bgp_damp_t *damps;
  mhash_t damp_hash;
  u32 *confed_peers; /* member ASes of the confederation (not ours) */
  u32 gtsm_peers[2]; /* peers with GTSM, IPv4 and IPv6: the node is on */
  u8 *shutdown_msg;  /* RFC 9003: for the next Administrative Shutdown or
		      * Reset we send (set by the CLI around the call) */
  /* IPv6 unicast (bgp_rib6.c) */
  bgp_rib6_path_t *rib6_paths;
  bgp_rib6_prefix_t *rib6_prefixes;
  mhash_t rib6_hash;
  u8 rib6_hash_ready;
  u8 ipv6_install_off;
  u32 rib6_n_paths, rib6_installed;
  u32 rib6_n_nh_inside;			   /* paths with nh_inside */
  ip6_address_t ipv6_next_hop;		   /* zero: the interface's address */
  bgp_ipv4_table_t *ipv4_tables;	   /* main table first */
  u8 ipv4_max_paths;			   /* ECMP: paths per prefix in the FIB, 1: off */
  struct bgp_prefix_list_t_ *prefix_lists; /* bgp_policy.c */
  struct bgp_community_list_t_ *community_lists;
  struct bgp_aspath_list_t_ *aspath_lists;
  struct bgp_route_policy_t_ *route_policies;
  u8 policy_out_in_use;	   /* some peer has an outbound filter */
  u8 ebgp_policy_off;	   /* bgp ebgp-requires-policy off (RFC 8212) */
  u8 ipv4_multipath_relax; /* ... also across neighbouring ASes */
  u8 ipv6_max_paths;	   /* the same for IPv6 unicast */
  u8 ipv6_multipath_relax;

  /* Configuration flags */
  u8 enable_from_config; /* Enable BGP from startup config */

  /* Logging */
  vlib_log_class_t log_class;

  u8 is_init; /* bgp_init() is done */

} bgp_main_t;

/* The state of the plugin (bgp.c) */
bgp_main_t *bgp_get_main (void);
bgp_main_t *bgp_get_main_if_init (void);
bgp_main_t *bgp_get_main_if_enabled (void);

static inline int
bgp_is_enabled (void)
{
  return bgp_get_main_if_enabled () != 0;
}

/* Function prototypes */

/* bgp_show.c */
void bgp_show_blank (vlib_main_t *vm);
clib_error_t *bgp_cli_unknown (unformat_input_t *input);
uword unformat_bgp_on_off (unformat_input_t *input, va_list *args);

/* The next attribute of a pass-on list (encoded path attributes) from offset
 * o: its header length, or 0 at the end. val, len: its value. */
static inline u32
bgp_pass_next (u8 *pass, u32 o, u8 **val, u32 *len)
{
  u32 left = vec_len (pass) - clib_min (o, vec_len (pass)), h;

  if (left < 3)
    return 0;
  h = (pass[o] & BGP_ATTR_FLAG_EXTENDED) ? 4 : 3;
  if (left < h)
    return 0;
  *len = h == 4 ? clib_net_to_host_u16 (*(u16 *) (pass + o + 2)) : pass[o + 2];
  *val = pass + o + h;
  return left < h + *len ? 0 : h;
}

/* A CLI command and its handler: BGP_CLI (name, "path", "help") { body }, with
 * vm, input and cmd */
#define BGP_CLI(name, cli_path, help)                                                              \
  static clib_error_t *name##_fn (vlib_main_t *vm, unformat_input_t *input,                        \
				  vlib_cli_command_t *cmd);                                        \
  VLIB_CLI_COMMAND (name, static) = {                                                              \
    .path = cli_path,                                                                              \
    .short_help = help,                                                                            \
    .function = name##_fn,                                                                         \
  };                                                                                               \
  static clib_error_t *name##_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)

/* Declares peer, the one with this address; returns an error without one */
#define BGP_GET_PEER(peer, addr)                                                                   \
  bgp_peer_config_t *peer = bgp_peer_lookup (addr);                                                \
  if (!peer)                                                                                       \
  return clib_error_return (0, "peer not found")

void bgp_evpn_send_all (bgp_evpn_route_t *route, u8 withdraw);

/* Every session. Like two nested loops: "break" ends only the inner one. */
#define bgp_foreach_session(s)                                                                     \
  for (bgp_worker_t *wrk_ = bgp_get_main ()->wrk; wrk_ < vec_end (bgp_get_main ()->wrk); wrk_++)   \
    pool_foreach (s, wrk_->session_pool)
u8 *format_bgp_col (u8 *s, va_list *args);

u32 bgp_show_peer_width (void);
u8 *format_bgp_duration (u8 *s, va_list *args);
u8 *format_bgp_since (u8 *s, va_list *args);

/* bgp.c */
clib_error_t *bgp_enable (vlib_main_t *vm);
clib_error_t *bgp_disable (vlib_main_t *vm);
u8 *format_bgp_state (u8 *s, va_list *args);
void bgp_store_adj_rib_in (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len,
			   bgp_rib_attrs_t *attrs);
void bgp_adj_rib_in_remove (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len,
			    u32 path_id);
void bgp_adj_rib_in_free (bgp_session_t *session);
void bgp_adj_rib_in_mark_stale (bgp_session_t *session);
void bgp_adj_rib_in_purge_stale (bgp_session_t *session);
bgp_evpn_route_map_t *bgp_route_map_find (u8 *name);
bgp_evpn_route_map_t *bgp_vni_route_map (bgp_vni_bd_map_t *map);
int bgp_evpn_rt_import_match (bgp_ext_community_t *rts, u32 vni);
int bgp_rt_list_match (bgp_ext_community_t *rts, bgp_ext_community_t *import_rts);
uword unformat_bgp_rt (unformat_input_t *input, va_list *args);
u8 *format_bgp_rt (u8 *s, va_list *args);
u32 bgp_evpn_put_rt (u8 *buffer, u32 offset, bgp_ext_community_t *rt);
bgp_vni_bd_map_t *bgp_vni_bd_map_find (u32 bd_id);
void bgp_announce_evpn_type3_for_bd (vlib_main_t *vm, u32 bd_id);

/* EVPN auto route-target (template AS:<VNI>) helpers */
u32 bgp_evpn_auto_rt_as (void);
/* The AS in a derived <AS>:<VNI>: the VNI takes 4 of the 6 bytes, so of a
 * 4-byte AS only the low 16 bits are used, as FRR does. */
#define BGP_EVPN_RT_AS(as) ((as) & 0xFFFF)
int bgp_evpn_vni_is_joined (u32 vni);

/* BGP memory pool helpers (see bgp.c). Switch the active per-CPU heap to the
 * dedicated BGP heap around an allocation/free, then restore it. Every alloc,
 * free, and realloc of a block that lives in the BGP heap must run between a
 * push/pop pair: VPP frees a block against whatever heap is currently active,
 * so freeing a BGP-heap block under the main heap would corrupt/assert. */
clib_mem_heap_t *bgp_mem_push_heap (void);
void bgp_mem_pop_heap (clib_mem_heap_t *old_heap);

/* mhash_free leaves the per-thread scratch keys (key_tmps) that mhash_init
 * allocated: only a later mhash_init on the same mhash frees them. Use this
 * wherever an mhash goes away for good. */
static inline void
bgp_mhash_free (mhash_t *h)
{
  uword i;
  mhash_free (h);
  for (i = 0; i < vec_len (h->key_tmps); i++)
    vec_free (h->key_tmps[i]);
  vec_free (h->key_tmps);
}

/* Main-thread critical section: the VPP worker barrier, so no worker runs
 * while BGP state shared with the data path (FIB, L2FIB, tunnels) changes.
 * Nests. */
void bgp_main_thread_lock (void);
void bgp_main_thread_unlock (void);

/* bgp_session.c */
bgp_session_t *bgp_session_alloc (u32 thread_index);
void bgp_session_free (bgp_session_t *session);
bgp_session_t *bgp_session_get (u32 session_index, u32 thread_index);
int bgp_session_connect (vlib_main_t *vm, bgp_peer_config_t *peer);
void bgp_session_disconnect (bgp_session_t *session);
void bgp_session_stop (bgp_session_t *session, u8 error_code, u8 error_subcode, bgp_retry_t retry);
/* Peer addresses are IPv4 or IPv6 (ip46_address_t). format_bgp_addr takes an
 * ip46_address_t *, unformat_bgp_addr takes either family and refuses IPv6
 * addresses that can't be told from IPv4 ones (::/96) or stand for them. */
format_function_t format_bgp_addr;
unformat_function_t unformat_bgp_addr;

/* ::ffff:0:0/96 */
static inline int
bgp_addr_is_mapped (const ip6_address_t *a)
{
  return a->as_u64[0] == 0 && a->as_u32[2] == clib_host_to_net_u32 (0xffff);
}

static inline int
bgp_addr_eq (const ip46_address_t *a, const ip46_address_t *b)
{
  return a->as_u64[0] == b->as_u64[0] && a->as_u64[1] == b->as_u64[1];
}

/* As numbers: IPv4 before IPv6 */
static inline int
bgp_addr_cmp (const ip46_address_t *a, const ip46_address_t *b)
{
  return memcmp (a, b, sizeof (*a));
}

/* The interface the main table reaches the address through, or ~0 */
u32 bgp_addr_egress (ip46_address_t *a);
int bgp_source_address (bgp_source_t *src, u8 is_ip4, ip46_address_t *a);
u8 bgp_source_is_set (bgp_source_t *src);
u8 *format_bgp_source (u8 *s, va_list *args);
void bgp_session_refresh_source (bgp_session_t *session);
void bgp_source_tick (void);

bgp_session_t *bgp_session_find_by_peer (ip46_address_t *peer_addr);
bgp_session_t *bgp_session_by_handle (session_handle_t handle);
clib_error_t *bgp_listen_update (void);
void bgp_listen_refresh (void);
bgp_peer_config_t *bgp_peer_lookup (ip46_address_t *addr);
void bgp_session_state_change (bgp_session_t *session, bgp_state_t new_state);
void bgp_process_rx_data (bgp_session_t *session, u8 *data, u32 len);
void bgp_session_handle_connect_retry_timer (bgp_session_t *session);
u8 *format_bgp_conn_mode (u8 *s, va_list *args);

/* bgp_packet.c */
void bgp_send_open (bgp_session_t *session);
void bgp_send_keepalive (bgp_session_t *session);
int bgp_send_route_refresh (bgp_session_t *session, u16 afi, u8 safi);
void bgp_send_end_of_rib (bgp_session_t *session, u16 afi, u8 safi);
void bgp_send_update_announce (bgp_session_t *session, bgp_prefix_t *prefix);
void bgp_send_evpn_update_announce (bgp_session_t *session, bgp_evpn_route_t *route);
void bgp_send_evpn_update_withdraw (bgp_session_t *session, bgp_evpn_route_t *route);
void bgp_send_notification (bgp_session_t *session, u8 error_code, u8 error_subcode);
int bgp_parse_message (bgp_session_t *session, u8 *data, u32 len);
int bgp_parse_update (bgp_session_t *session, u8 *data, u32 len);
void bgp_send_rib_update_announce (bgp_session_t *session, bgp_rib_entry_t *entry);
void bgp_handle_route_refresh (bgp_session_t *session, u16 afi, u8 safi);

/* bgp_rib.c - IPv4 unicast RIB */
void bgp_rib_init (bgp_main_t *bm);
void bgp_rib_cleanup (bgp_main_t *bm);
void bgp_rib_add_entry (ip4_address_t *prefix, u8 prefix_len, bgp_rib_attrs_t *attrs,
			u32 peer_session_index, bgp_rib_source_t source);
int bgp_rib_delete_entry (ip4_address_t *prefix, u8 prefix_len, u32 peer_session_index,
			  u32 path_id);
void bgp_rib_readvertise (ip4_address_t *prefix, u8 prefix_len);
void bgp_rib_advertise_all (bgp_session_t *session);
/* An IPv4 unicast route a peer has from us, for show commands */
typedef struct
{
  ip4_address_t prefix;
  ip4_address_t next_hop;
  u8 len;
  u8 origin;
  u32 local_pref;
  u32 path_id; /* ADD-PATH send, else 0 */
} bgp_adv_route_t;
u32 bgp_ipv4_advertised (bgp_session_t *s, bgp_adv_route_t **routes);
void bgp_rib_resync_all (void);
int bgp_rib_has_path (ip4_address_t *prefix, u8 prefix_len, u32 peer_session_index, u32 path_id);
int bgp_rib_path_usable (bgp_rib_prefix_t *rp, bgp_rib_entry_t *e);
void bgp_nh_tick (void);
void bgp_rib6_nh_tick (void);
u8 bgp_rib6_usable (bgp_rib6_path_t *p);
u32 bgp_rib_count_in_fib (u32 fib_index);
void bgp_rib_clear_fib (void);
void bgp_rib_cleanup_peer_routes (u32 peer_session_index);
void bgp_rib_mark_peer_stale (u32 peer_session_index);
u32 bgp_rib_purge_peer_stale (u32 peer_session_index);
u8 *format_bgp_rib_source (u8 *s, va_list *args);

/* bgp_redist.c - our prefixes, redistributed static routes */
bgp_prefix_t *bgp_prefix_pool_find (ip4_address_t *prefix, u8 len);
bgp_prefix_t *bgp_prefix_pool_add (ip4_address_t *prefix, u8 len);
void bgp_prefix_pool_del (bgp_prefix_t *p);
int bgp_evpn_route_for_peer (bgp_evpn_route_t *r, bgp_session_t *s);
int bgp_prefix_for_peer (bgp_prefix_t *p, bgp_session_t *s);
void bgp_redist_remove (bgp_prefix_t *p);
void bgp_redist_tick (void);

/* bgp_ipv4_table.c - routing tables of the IPv4 unicast routes */
void bgp_ipv4_tables_init (void);
bgp_ipv4_table_t *bgp_ipv4_table_find (u32 table_id);
int bgp_ipv4_table_imports (bgp_ipv4_table_t *t, bgp_ext_community_t *rts);
int bgp_ipv4_table_imports_prefix (bgp_ipv4_table_t *t, bgp_rib_prefix_t *rp);
/* Learned prefixes the table imports (installed or not), and our prefixes of
 * the table in exported (bgp_ipv4_exported) */
void bgp_ipv4_table_counts (bgp_ipv4_table_t *t, uword *exported, u32 *n_imported, u32 *n_exported);
int bgp_ipv4_prefix_is_advertised (bgp_prefix_t *p);
bgp_ext_community_t *bgp_ipv4_prefix_rts (bgp_prefix_t *p);
void bgp_ipv4_policy_changed (void);
clib_error_t *bgp_ctl_ipv4_table (u8 is_add, u32 table_id, u8 *route_map, int install,
				  int advertise);

/* ---------------------------------------------------------------------------
 * Control-plane operations (bgp_ctl_*). Every configuration change goes
 * through one of these, from the CLI, the binary API and the startup config
 * alike, so all three behave the same. They run on the main thread, return 0
 * or an error describing what is wrong, and take the worker barrier
 * themselves where needed (it nests).
 * ------------------------------------------------------------------------- */
typedef struct
{
  ip46_address_t remote;
  ip46_address_t local; /* 0: any */
  u32 remote_as;
  u32 local_as;	     /* 0: global local-as */
  u32 sw_if_index;   /* ~0: any */
  u32 hold_time;     /* 0 or 3-65535 */
  u32 connect_retry; /* seconds */
  u32 max_routes;    /* 0: no limit */
  u8 mode;	     /* bgp_conn_mode_t */
  u8 add_path;	     /* BGP_ADDPATH_* for L2VPN EVPN */
  u8 max_routes_warning_only;
  u8 soft_reconfig;
  u8 enable;	  /* start the session now */
  u8 dynamic;	  /* a dynamic neighbor */
  u8 probe;	  /* gone before anybody sees it (bgp_peer_group.c) */
  u32 local_pref; /* default BGP_DEFAULT_LOCAL_PREF */
  u8 next_hop_self;
  u8 enforce_first_as; /* default 1 */
  u8 allowas_in;       /* 0..BGP_ALLOWAS_IN_MAX */
  bgp_source_t update_source;
  u8 afi_ipv4_unicast; /* default 1 */
  u8 afi_l2vpn_evpn;   /* default 1 */
} bgp_ctl_peer_t;

#define BGP_DEFAULT_LOCAL_PREF 100
#define BGP_ALLOWAS_IN_MAX     10

/* iBGP / eBGP settings to change on an existing peer: only the set_* ones. */
typedef struct
{
  u32 local_pref;
  u8 next_hop_self;
  u8 enforce_first_as;
  u8 allowas_in;
  bgp_source_t update_source;
  u8 afi_ipv4_unicast;
  u8 afi_l2vpn_evpn;
  u8 afi_ipv6_unicast;
  u8 set_afi_ipv4_unicast : 1;
  u8 set_afi_ipv6_unicast : 1;
  u8 set_afi_l2vpn_evpn : 1;
  u8 set_local_pref : 1;
  u8 set_next_hop_self : 1;
  u8 set_enforce_first_as : 1;
  u8 set_allowas_in : 1;
  u8 set_update_source : 1;
} bgp_ctl_peer_opts_t;

void bgp_ctl_peer_defaults (bgp_ctl_peer_t *a);
clib_error_t *bgp_ctl_set_local_as (u32 as);
clib_error_t *bgp_ctl_set_router_id (ip4_address_t *router_id);
clib_error_t *bgp_ctl_peer_add (bgp_ctl_peer_t *a);
clib_error_t *bgp_ctl_peer_delete (ip46_address_t *addr);
clib_error_t *bgp_ctl_peer_enable (ip46_address_t *addr, u8 enable);
clib_error_t *bgp_ctl_peer_set_mode (ip46_address_t *addr, u8 mode);
clib_error_t *bgp_ctl_peer_set_add_path (ip46_address_t *addr, u8 flags);
clib_error_t *bgp_ctl_peer_set_add_path_ipv4 (ip46_address_t *addr, u8 flags);
clib_error_t *bgp_ctl_peer_set_add_path_ipv6 (ip46_address_t *addr, u8 flags);
void bgp_cli_capture (uword arg, u8 *buffer, uword n);
clib_error_t *bgp_peer_add_unformat (unformat_input_t *input, bgp_ctl_peer_t *a);
clib_error_t *bgp_ctl_peer_group_add_del (u8 *name, u8 *options, u8 is_add);
clib_error_t *bgp_ctl_peer_group_setting (u8 *name, u8 *setting, u8 is_add);
clib_error_t *bgp_ctl_peer_group_member (u8 *name, ip46_address_t *addr, u8 is_add);
clib_error_t *bgp_ctl_listen_range (ip46_address_t *prefix, u8 len, u8 is_ip6, u8 *group, u32 limit,
				    u8 is_add);
u32 bgp_peer_group_members (bgp_peer_group_t *g, u8 dynamic_only);
int bgp_peer_dynamic_accept (ip46_address_t *addr, session_handle_t handle, void *accept_evt,
			     const char **why);
int bgp_peer_is_pending (ip46_address_t *addr);
void bgp_peer_pending_closed (session_handle_t handle);
void bgp_peer_pending_flush (void);
void bgp_accept_evt (void *arg);
void bgp_held_tick (f64 now);
void bgp_held_flush (void);
void bgp_accept_drop (void *arg);
void bgp_peer_group_tick (void);
void bgp_peer_group_pending (void);
bgp_listen_range_t *bgp_listen_range_find (ip46_address_t *addr);
u8 bgp_listen_range_has (bgp_listen_range_t *r, ip46_address_t *a);
clib_error_t *bgp_ctl_peer_default_originate (ip46_address_t *addr, u8 is_ip6, u8 on);
u8 bgp_default_originated (bgp_session_t *s, u8 is_ip6);
void bgp_default_originate_send (bgp_session_t *s, u8 is_ip6, u8 is_add);
void bgp_rib6_readvertise (bgp_session_t *s, ip6_address_t *prefix, u8 len);
clib_error_t *bgp_ctl_peer_set_soft_reconfig (ip46_address_t *addr, u8 enable);
clib_error_t *bgp_ctl_peer_set_options (ip46_address_t *addr, bgp_ctl_peer_opts_t *o);
clib_error_t *bgp_ctl_peer_set_max_routes (ip46_address_t *addr, u32 n, u8 warning_only);
clib_error_t *bgp_ctl_peer_clear (ip46_address_t *addr); /* NULL: all */
clib_error_t *bgp_ctl_peer_soft_in (ip46_address_t *addr);
clib_error_t *bgp_ctl_peer_route_refresh (ip46_address_t *addr, u16 afi, u8 safi);
clib_error_t *bgp_ctl_ipv4_prefix (u8 is_add, ip4_address_t *prefix, u8 len,
				   ip4_address_t *next_hop, u32 table_id);
clib_error_t *bgp_ctl_evpn_vni (u8 is_add, u32 vni, u32 bd_id, u32 originator_sw_if_index,
				u8 *route_map, int mpls, u32 label);
clib_error_t *bgp_ctl_evpn_l3vni (u8 is_add, u32 vni, u32 bd_id, u32 bvi, int mpls, u32 label);
clib_error_t *bgp_ctl_evpn_route_map_rt (u8 is_add, u8 *name, bgp_ext_community_t *rt, u8 import,
					 u8 export);
clib_error_t *bgp_ctl_evpn_route_map_del (u8 *name);
clib_error_t *bgp_ctl_evpn_import_policy (u8 any);
clib_error_t *bgp_ctl_evpn_auto_rt (u8 import, u8 any_as, u8 export, u32 as);
clib_error_t *bgp_ctl_evpn_limits (bgp_limits_t *limits);
clib_error_t *bgp_ctl_evpn_es_df (u8 *esi, u8 alg, u16 pref);
u8 *format_bgp_evpn_df_alg (u8 *s, va_list *args);
uword unformat_bgp_evpn_df_alg (unformat_input_t *input, va_list *args);
clib_error_t *bgp_ctl_evpn_es (u8 is_add, u8 *esi, u32 sw_if_index, u8 single_active);
clib_error_t *bgp_ctl_evpn_mac_ip (u8 is_add, u8 *mac, ip4_address_t *ip, u32 vni, u32 ethernet_tag,
				   ip4_address_t *next_hop);
clib_error_t *bgp_ctl_evpn_imet (u8 is_add, u32 vni, u32 ethernet_tag,
				 ip4_address_t *originating_ip, ip4_address_t *next_hop);
/* gw: zero for none, else of the prefix's family */
clib_error_t *bgp_ctl_evpn_prefix (u8 is_add, u8 is_ip6, ip46_address_t *prefix, u8 len, u32 l3vni,
				   ip46_address_t *gw);
clib_error_t *bgp_ctl_evpn_announce_bd (u32 bd_id);
void bgp_send_update_withdraw (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len);
void bgp_send_update_withdraw_id (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len,
				  u32 path_id);
u32 bgp_rib_addpath_peers (void);
void bgp_rib6_add (bgp_rib6_path_t *a);
void bgp_batch_begin (bgp_session_t *s);
void bgp_batch_end (bgp_session_t *s);
void bgp_mrai_tick (bgp_session_t *s, f64 now);
void bgp_mrai_reset (bgp_session_t *s);
void bgp_rib_send_current (bgp_session_t *s, ip4_address_t *prefix, u8 len);
void bgp_agg_contrib (ip4_address_t *p, u8 len, int delta);
clib_error_t *bgp_tcpc_check (ip46_address_t *addr);
bgp_tcpc_t *bgp_tcpc_add (u8 kind, ip46_address_t *addr, u16 port, u32 retry);
void bgp_tcpc_del (bgp_tcpc_t *c);
bgp_tcpc_t *bgp_tcpc_find (u8 kind, ip46_address_t *addr, u16 port);
void bgp_tcpc_send (bgp_tcpc_t *c, u8 *data, u32 len);
void bgp_tcpc_drop (bgp_tcpc_t *c, char *why);
void bgp_tcpc_reconnect (bgp_tcpc_t *c, u16 port);
void bgp_tcpc_tick (f64 now);
void bgp_session_set_local (bgp_session_t *session, ip46_address_t *local);

/* One of our addresses on this session: the connection's, or our next hop */
static inline u8
bgp_session_is_our_ip4 (bgp_session_t *s, ip4_address_t *a)
{
  return a->as_u32 == s->local_ip4.as_u32 ||
	 (ip46_address_is_ip4 (&s->local_addr) && a->as_u32 == s->local_addr.ip4.as_u32);
}
/* Inbound connections from unknown peers (bgp_session.c) */
#define BGP_REFUSED_UNKNOWN    2
#define BGP_REFUSED_DISABLED   3
#define BGP_REFUSED_LOCAL_ADDR 4
extern const char *bgp_refused_reasons[];
void bgp_refused_tick (f64 now);
format_function_t format_bgp_tcpc;
void bgp_rpki_up (bgp_tcpc_t *c);
void bgp_rpki_down (bgp_tcpc_t *c);
void bgp_rpki_free (bgp_tcpc_t *c);
void bgp_rpki_rx (bgp_tcpc_t *c);
void bgp_rpki_tick (bgp_tcpc_t *c, f64 now);
u8 bgp_rpki_validate (ip4_address_t *p, u8 len, u32 origin);
u32 bgp_rpki_origin (u32 *as_path, u32 confed_len, u8 as_set);
format_function_t format_bgp_rpki_state;
void bgp_rib_rpki_revalidate (void);
void bgp_rib6_rpki_walk (u8 all);
u8 bgp_rpki_validate6 (ip6_address_t *p, u8 len, u32 origin);
clib_error_t *bgp_ctl_rpki_roa6 (u8 is_add, ip6_address_t *prefix, u32 len, u32 max_len, u32 asn);
u8 *format_bgp_vrp (u8 *s, va_list *args);
void bgp_rib_rpki_revalidate_all (void);
void bgp_bmp_up (bgp_tcpc_t *c);
void bgp_build_header (u8 *buffer, u16 length, u8 type);
void bgp_bmp_peer_up (bgp_session_t *s);
void bgp_bmp_peer_down (bgp_session_t *s);
void bgp_bmp_notification (bgp_session_t *s, u8 *pdu, u32 len, u8 tx);
void bgp_bmp_route_monitor (bgp_session_t *s, u8 *pdu, u32 len);
void bgp_bmp_down (bgp_tcpc_t *c);
void bgp_bmp_tx (bgp_tcpc_t *c);
void bgp_bmp_tick (bgp_tcpc_t *c, f64 now);
void bgp_bmp_rx (bgp_tcpc_t *c);
int bgp_damp_event (bgp_session_t *s, ip4_address_t *p, u8 len, u32 penalty);
f64 bgp_damp_decay (bgp_damp_t *d, f64 now);
f64 bgp_damp_reuse_in (bgp_damp_t *d, f64 now);
int bgp_damp_suppressed (ip46_address_t *peer, ip4_address_t *p, u8 len);
void bgp_damp_tick (f64 now);
void bgp_rib_damp_mark (ip46_address_t *peer, ip4_address_t *p, u8 len, u8 on);
int bgp_agg_suppressed (ip4_address_t *p, u8 len);
int bgp_agg_is_active (ip4_address_t *p, u8 len, bgp_session_t *s);
void bgp_agg_readvertise (ip4_address_t *p, u8 len);
u8 bgp_ipv4_is_own (ip4_address_t *prefix, u8 len, bgp_session_t *s);
void bgp_agg_recount (void);
void bgp_agg_advertise_all (bgp_session_t *s);
void bgp_send_aggregate_announce (bgp_session_t *s, bgp_aggregate_t *a);
void bgp_rib_readvertise (ip4_address_t *prefix, u8 prefix_len);
clib_error_t *bgp_gtsm_set (bgp_peer_config_t *peer, u32 hops);
void bgp_gtsm_show (vlib_main_t *vm, bgp_peer_config_t *peer);

/* bgp_auth.c */
int bgp_auth_supported (void);
int bgp_auth_is_key_setting (u8 *setting);
void bgp_auth_key_free (bgp_tcp_key_t *k);
format_function_t format_bgp_auth_key;

/* bgp_running.c */
u8 **bgp_running_config (void);
void bgp_peer_config_from (bgp_peer_config_t *peer, bgp_ctl_peer_t *a);
bgp_peer_config_t *bgp_peer_group_base (bgp_peer_group_t *g, u8 is_ip6);
format_function_t format_bgp_plist_entry;
format_function_t format_bgp_clist_entry;
format_function_t format_bgp_aspath_entry;
format_function_t format_bgp_rpol_entry;
int bgp_auth_range_has_keys (ip46_address_t *addr);
int bgp_auth_endpoint (session_endpoint_cfg_t *sep, bgp_peer_config_t *peer, u32 **indices);
void bgp_auth_done (session_endpoint_cfg_t *sep, u32 **indices);
int bgp_auth_connect (vnet_connect_args_t *a, bgp_peer_config_t *peer);
void bgp_auth_peer_free (bgp_peer_config_t *peer);
void bgp_auth_show (vlib_main_t *vm, bgp_peer_config_t *peer);
clib_error_t *bgp_ctl_peer_tcp_key (ip46_address_t *addr, u8 is_add, bgp_tcp_key_t *key);
u8 *format_bgp_cfg_line (u8 *s, va_list *args);
int bgp_rib6_del (ip6_address_t *prefix, u8 len, u32 session_index, u32 path_id);
u32 bgp_rib6_peer_down (u32 session_index);
void bgp_rib6_mark_peer_stale (u32 session_index);
u32 bgp_rib6_purge_peer_stale (u32 session_index);
void bgp_rib6_adj_in_set (bgp_session_t *s, bgp_rib6_path_t *a);
void bgp_rib6_adj_in_del (bgp_session_t *s, ip6_address_t *prefix, u8 len, u32 path_id);
void bgp_rib6_adj_in_free (bgp_session_t *s);
void bgp_rib6_adj_in_mark_stale (bgp_session_t *s);
void bgp_rib6_adj_in_purge_stale (bgp_session_t *s);
u32 bgp_rib6_soft_in (bgp_session_t *s, bgp_peer_config_t *peer, u32 *skipped);
bgp_rib6_key_t *bgp_rib6_take_networks (void);
void bgp_rib6_put_networks (bgp_rib6_key_t *ours);
void bgp_rib6_advertise_all (bgp_session_t *s);
/* An IPv6 unicast route a peer has from us, for show commands */
typedef struct
{
  ip6_address_t prefix;
  ip6_address_t next_hop;
  u8 len;
  u8 origin;
  u32 local_pref;
} bgp_adv_route6_t;
u8 bgp_rib6_has_path (ip6_address_t *prefix, u8 len, u32 session_index, u32 path_id);
u32 bgp_rib6_received (bgp_session_t *s);
u32 bgp_rib6_advertised (bgp_session_t *s, bgp_adv_route6_t **routes);
int bgp_rib6_local_nh (bgp_session_t *s, ip6_address_t *nh);
void bgp_send_ipv6_withdraw (bgp_session_t *s, ip6_address_t *prefix, u8 len, u32 path_id);

/* bgp_api.c */
clib_error_t *bgp_api_init (vlib_main_t *vm);
void bgp_evpn_set_flags (u32 sw_if_index, vnet_sw_interface_flags_t flags);
void bgp_api_send_peer_state_change (ip46_address_t *remote, bgp_state_t state);
void bgp_api_send_evpn_drop_event (u8 reason, ip46_address_t *peer, u32 vni, u8 route_type,
				   u64 dropped_total);

/* bgp_l2_mac.c - L2 MAC learning integration and EVPN dataplane programming */
clib_error_t *bgp_l2_mac_enable (void);
void bgp_evpn_l2_init (bgp_main_t *bm);
/* Mark keys for recompute by the bgp-evpn-l2 node (BGP thread). */
void bgp_evpn_l2_mark_mac (u32 vni, const u8 *mac);
void bgp_evpn_l2_mark_imet (u32 vni, ip4_address_t *vtep, u32 label);
void bgp_evpn_l2_mark_prefix (u32 vni, const u8 *prefix, u8 ip_len, u8 len);
void bgp_evpn_l2_mark_esi (const u8 *esi);
void bgp_evpn_l2_resync_all (void);
void bgp_evpn_local_vtep (bgp_vni_bd_map_t *map, ip4_address_t *out);
int bgp_evpn_addr_is_ours (const ip4_address_t *a);

/* The MAC Mobility sequence that beats seq: one more, but never wrapped to 0
 * (it would lose for good); at the top, equal sequences go to the lower
 * VTEP (RFC 7432 15.1). */
static_always_inline u32
bgp_evpn_seq_next (u32 seq)
{
  return seq == ~0u ? seq : seq + 1;
}
int bgp_evpn_rib_entry_from_us (bgp_evpn_rib_entry_t *e);
void bgp_evpn_l2_tick (f64 now);
void bgp_evpn_bd_init (bgp_main_t *bm);
int bgp_evpn_bd_sync (void);
u32 bgp_evpn_bvi_fib_index (bgp_vni_bd_map_t *map, u8 is_ip6);
/* Remove everything BGP programmed (bgp disable). Main thread. */
void bgp_evpn_l2_flush_all (void);
u8 *format_bgp_evpn_l2_state (u8 *s, va_list *args); /* bgp_evpn_route_filter_t * */
u8 *format_bgp_evpn_rd (u8 *s, va_list *args);
u32 bgp_evpn_l2_mac_interface (u32 vni, const u8 *mac, bgp_evpn_nh_t *to);
u32 bgp_evpn_l2_flood_interface (u32 vni, ip4_address_t *vtep, u32 label, f64 *since);
f64 bgp_evpn_l2_prefix_installed (u32 vni, const u8 *prefix, u8 ip_len, u8 len,
				  bgp_evpn_rib_entry_t *e);

/* EVPN route lookup (bgp_evpn_route.c). Zero fields match everything. */
typedef struct
{
  u8 route_type; /* 1 to 5 */
  u8 have_mac;
  u8 mac[6];
  u8 ip_len; /* 0 / 32 / 128; Type 2 IP, Type 3 and 4 originator */
  u8 ip[16];
  /* Routes inside a prefix: Type 5 prefixes as specific or more so, Type 2
   * IPs. pfx_ip_len: 32 / 128, 0: not set */
  u8 pfx_ip_len, pfx_len;
  u8 pfx[16];
  u32 vni;
  /* bridge-domain: bgp_evpn_filter_set_bd sets all of these */
  u8 have_bd;
  u32 bd_id, bd_vni; /* bd_vni 0: matches nothing */
  u8 have_rd, have_rt;
  u8 rd[8];		  /* by value: <AS>:<n> matches RD types 0 and 2 */
  bgp_ext_community_t rt; /* as BGP_RT_ANY_AS: any AS */
  ip46_address_t peer;	  /* then without our own routes */
  u8 only;		  /* BGP_EVPN_ONLY_* */
} bgp_evpn_route_filter_t;

#define BGP_EVPN_ONLY_RECEIVED 1
#define BGP_EVPN_ONLY_OWN      2

/* One path of a route: received (e) or our own */
typedef struct
{
  bgp_evpn_rib_entry_t *e;
  bgp_evpn_route_t *own;
  u8 route_type;
  u8 mac[6];
  u8 ip_len;
  u8 ip[16];	 /* Type 2 IP, Type 3 and 4 originator, Type 5 prefix */
  u8 prefix_len; /* Type 5 */
  u8 rd[8];
  u8 esi[10];
  u8 rmac[6]; /* Type 5 */
  u32 vni;
  u32 ethernet_tag;
  u32 mobility_seq;
  u8 sticky;
  ip4_address_t vtep;
  u8 mpls;
  u32 label; /* MPLS */
  u8 imported;
  u8 best;
  u8 learned;	    /* ours, from local MAC learning */
  u32 sw_if_index;  /* Type 2: where VPP sends the MAC; Type 3: the flood
		     * tunnel; ~0: none */
  bgp_evpn_nh_t to; /* Type 2: its VTEP, 0: a local interface. Every type:
		     * .installed, when BGP programmed it */
} bgp_evpn_path_t;

void bgp_evpn_rib_path (bgp_evpn_rib_entry_t *e, bgp_evpn_path_t *p);

/* Filter arguments of a command, one at a time */
uword unformat_bgp_evpn_filter (unformat_input_t *input, va_list *args);
int bgp_evpn_filter_is_set (bgp_evpn_route_filter_t *f);
void bgp_evpn_filter_set_bd (bgp_evpn_route_filter_t *f, u32 bd_id);
int bgp_evpn_filter_vni_matches (bgp_evpn_route_filter_t *f, u32 vni);
void bgp_evpn_show_filter_bd (vlib_main_t *vm, bgp_evpn_route_filter_t *f);
int bgp_evpn_rib_entry_matches (bgp_evpn_route_filter_t *f, bgp_evpn_rib_entry_t *e);
bgp_ext_community_t *bgp_evpn_export_rts (u32 vni);
bgp_ext_community_t *bgp_evpn_path_rts (bgp_evpn_path_t *p);
clib_error_t *bgp_show_error (vlib_main_t *vm, unformat_input_t *input, const char *text);
bgp_evpn_path_t *bgp_evpn_route_lookup (bgp_evpn_route_filter_t *f);

/* bgp_evpn_rib.c - EVPN Adj-RIB-In */
void bgp_evpn_rib_init (void);
void bgp_evpn_rib_reset (void);
u32 bgp_evpn_attrs_get (u8 *attrs, u32 len, u8 as4);
void bgp_evpn_attrs_put (u32 ref);
int bgp_evpn_rib_update (bgp_evpn_rib_entry_t *route);
void bgp_evpn_rib_withdraw (bgp_evpn_rib_key_t *key);
void bgp_evpn_rib_peer_down (ip46_address_t *peer);
void bgp_evpn_rib_mark_peer_stale (ip46_address_t *peer);
u32 bgp_evpn_rib_purge_peer_stale (ip46_address_t *peer);
void bgp_evpn_rib_mark_peer_dirty (ip46_address_t *peer);
int bgp_evpn_rib_entry_imported (bgp_evpn_rib_entry_t *e);
bgp_evpn_rib_entry_t *bgp_evpn_rib_best_mac (u32 vni, const u8 *mac);
void bgp_evpn_rib_mac_ips (u32 vni, const u8 *mac, ip4_address_t *vtep, bgp_evpn_mac_ip_t **ips);
clib_error_t *bgp_ctl_evpn_arp_suppress (u32 vni, u8 on);
u8 bgp_evpn_arp_suppress_supported (void);
bgp_evpn_rib_entry_t *bgp_evpn_rib_best_mac_but (u32 vni, const u8 *mac, bgp_evpn_rib_entry_t *but);
int bgp_evpn_rib_want_imet (u32 vni, ip4_address_t *vtep, u32 label);
void bgp_evpn_rib_resolve (bgp_evpn_rib_entry_t *e);
void bgp_evpn_rib_resolve_all (void);
int bgp_evpn_rib_es_vteps (const u8 *esi, u32 vni, bgp_evpn_nh_t **out, u8 *single_active);
bgp_evpn_es_member_t *bgp_evpn_rib_es_members (const u8 *esi);
void bgp_evpn_rib_prefix_paths (u32 vni, const u8 *prefix, u8 ip_len, u8 len,
				bgp_evpn_rib_entry_t ***out);
void bgp_evpn_rib_mark_esi_macs (const u8 *esi);
int bgp_evpn_esi_is_zero (const u8 *esi);

/* The MPLS label of a stored route, 0: VXLAN */
static_always_inline u32
bgp_evpn_rib_label (bgp_evpn_rib_entry_t *e)
{
  return e->mpls ? e->label >> 4 : 0;
}

/* The overlay index of a Type 5 route when it is a gateway IP (RFC 9136 3.2),
 * else 0: no router MAC and no ESI with it. The prefix is then routed to the
 * gateway in the VRF. A link-local address needs an interface: not usable. */
static_always_inline ip46_address_t *
bgp_evpn_rib_gateway (bgp_evpn_rib_entry_t *e)
{
  static const u8 no_esi[10];
  if (e->key.route_type != BGP_EVPN_IP_PREFIX || e->mpls || e->has_rmac ||
      ip46_address_is_zero (&e->gw) || memcmp (e->esi, no_esi, 10) ||
      (e->key.ip_len == 128 && ip6_address_is_link_local_unicast (&e->gw.ip6)))
    return 0;
  return &e->gw;
}

/* bgp_evpn_mpls.c - EVPN over MPLS */
#define BGP_EVPN_MPLS_LABEL_MIN	 16	/* below: reserved */
#define BGP_EVPN_MPLS_LABEL_BASE 100000 /* first one we choose */
#define BGP_EVPN_MPLS_LABEL_MAX	 0xFFFFF
clib_error_t *bgp_evpn_encap_check (bgp_vni_bd_map_t *map, u32 bd_id, int mpls, u32 label);
int bgp_evpn_encap_set (bgp_vni_bd_map_t *map, int mpls, u32 label);
u32 bgp_evpn_label_field (u32 vni, u8 in_nlri);
fib_mpls_label_t *bgp_evpn_mpls_label_stack (u32 label);
u32 bgp_evpn_mpls_tunnel_add (ip4_address_t *pe, u32 label, u32 bd_index);
void bgp_evpn_mpls_tunnel_del (u32 sw_if_index, u32 bd_index);
void bgp_evpn_mpls_rx_release_bd (u32 bd_index);
void bgp_evpn_mpls_tunnel_flood (u32 sw_if_index, u32 bd_index, u8 on);
int bgp_evpn_mpls_tunnel_no_lsp (u32 sw_if_index);
int bgp_evpn_mpls_prefix_no_lsp (bgp_evpn_remote_prefix_t *p);
void bgp_evpn_mpls_tick (void);
void bgp_evpn_mpls_rx_sync (void);
void bgp_evpn_mpls_rx_flush (void);
u8 *format_bgp_evpn_mpls_rx (u8 *s, va_list *args); /* bgp_evpn_route_filter_t * */

/* bgp_summary.c - what BGP holds per address family */
enum
{
  BGP_FAMILY_IPV4_UNICAST = 0,
  BGP_FAMILY_L2VPN_EVPN = 1,
  BGP_FAMILY_IPV6_UNICAST = 2,
  BGP_FAMILY_N,
};

typedef struct
{
  u32 routes;	 /* learned from the peers: distinct NLRIs */
  u32 paths;	 /* ... with each peer (and path ID) counted */
  u32 imported;	 /* paths that passed the import policy */
  u32 installed; /* remote MACs, flood tunnels, prefixes */
  u32 own;
  u32 exported; /* ours that at least one peer has */
} bgp_evpn_type_summary_t;

typedef struct
{
  u8 enabled;	/* on a peer, or there are routes */
  u32 peers;	/* configured with the family */
  u32 peers_up; /* Established and negotiated */
  u32 routes;	/* learned from the peers: distinct prefixes or NLRIs */
  u32 paths;
  u32 best;			   /* learned prefixes with a best path; EVPN: imported paths */
  u32 installed;		   /* FIB entries; EVPN: MACs, flood tunnels and prefixes */
  u32 own;			   /* routes we originate */
  u32 imported;			   /* IPv4: learned prefixes a table imports; IPv6: best; EVPN:
				    * paths that passed the import policy */
  u32 exported;			   /* different routes that at least one peer has from us */
  bgp_evpn_type_summary_t evpn[6]; /* by route type */
} bgp_family_summary_t;

void bgp_family_summary (bgp_family_summary_t *families);
/* Routes of a VNI: paths imported, and ours that at least one peer has */
typedef struct
{
  u32 vni;
  u32 imported;
  u32 exported;
} bgp_evpn_vni_usage_t;
/* One element per VNI mapping, in their order; the caller frees it */
bgp_evpn_vni_usage_t *bgp_evpn_vni_usage (void);
/* Our EVPN routes the peer has: their number; and the routes, if wanted */
u32 bgp_evpn_advertised (bgp_session_t *s, bgp_evpn_route_t **routes);
/* The IPv4 prefixes at least one peer has from us, as a hash of
 * bgp_ipv4_key (). The caller frees it. */
uword *bgp_ipv4_exported (void);
static inline uword
bgp_ipv4_key (ip4_address_t *prefix, u8 len)
{
  return ((uword) prefix->as_u32 << 8) | len;
}
void bgp_show_families (vlib_main_t *vm);

/* bgp_evpn_limits.c - limits, route accounting, drop events, metrics */
void bgp_limits_init (void);
int bgp_evpn_admit (bgp_evpn_rib_entry_t *route); /* 0 or BGP_DROP_* + 1 */
int bgp_ipv4_admit (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len,
		    u32 path_id); /* 0 or BGP_DROP_* + 1 */
void bgp_ipv4_record_drop (bgp_session_t *session, bgp_drop_reason_t reason);
void bgp_ipv4_account (ip46_address_t *peer_addr, int delta);
int bgp_ipv6_admit (bgp_session_t *session, ip6_address_t *prefix, u8 prefix_len,
		    u32 path_id); /* 0 or BGP_DROP_* + 1 */
void bgp_ipv6_record_drop (bgp_session_t *session, bgp_drop_reason_t reason);
void bgp_ipv6_account (ip46_address_t *peer_addr, int delta);
void bgp_heap_sample (void);
void bgp_main_heap_sample (void);
/* BFD (bgp_bfd.c) */
enum
{
  BGP_BFD_NONE = 0,
  BGP_BFD_WAIT_UP,
  BGP_BFD_UP,
  BGP_BFD_PENDING,   /* Established; waiting for the peer to be */
  BGP_BFD_NO_ANSWER, /* the peer did not bring BFD up: not used */
};
int bgp_bfd_in_use (void);
void bgp_bfd_session_up (bgp_session_t *s);
void bgp_bfd_session_established (bgp_session_t *s);
void bgp_bfd_session_down (bgp_session_t *s);
void bgp_bfd_poll (void);
/* Filters of IPv4 and IPv6 unicast (bgp_policy.c). A prefix of either family:
 * ::/0 and 0.0.0.0/0 differ only in is_ip6. */
typedef struct
{
  ip46_address_t addr;
  u8 is_ip6;
  u8 len;
} bgp_pfx_t;

typedef struct
{
  u32 seq;
  u8 permit;
  bgp_pfx_t prefix;
  u8 ge, le;
} bgp_plist_entry_t;
typedef struct bgp_prefix_list_t_
{
  u8 *name;
  bgp_plist_entry_t *entries; /* by seq */
} bgp_prefix_list_t;
typedef struct
{
  u32 seq;
  u8 permit;
  u32 *comms; /* all of them; none: any route */
} bgp_clist_entry_t;
typedef struct bgp_community_list_t_
{
  u8 *name;
  bgp_clist_entry_t *entries; /* by seq */
} bgp_community_list_t;
typedef struct
{
  u32 seq;
  u8 permit;
  u8 *src; /* the regex as given */
  regex_t re;
} bgp_aspath_entry_t;
typedef struct bgp_aspath_list_t_
{
  u8 *name;
  bgp_aspath_entry_t *entries; /* by seq */
} bgp_aspath_list_t;
/* One route-policy entry: matches (all must hold), then permit (with the
 * sets) or deny */
/* route-policy "set next-hop" (bgp_evpn.api: bgp_next_hop_type) */
typedef enum
{
  BGP_POLICY_NH_NONE = 0,
  BGP_POLICY_NH_ADDRESS,   /* in and out */
  BGP_POLICY_NH_SELF,	   /* out: our address (update-source, else the session's) */
  BGP_POLICY_NH_UNCHANGED, /* out: as learned, also to eBGP */
  BGP_POLICY_NH_PEER,	   /* in: the peer's address */
  BGP_POLICY_NH_N,
} bgp_policy_nh_t;

typedef struct
{
  u32 seq;
  u8 permit;
  u8 *m_plist, *m_clist, *m_aslist;
  u8 m_rpki; /* 0: any, else BGP_RPKI_* + 1 */
  u8 set_lp, set_med;
  u32 lp, med;
  u32 prepend_as;
  u8 prepend_n;
  u32 *comm_add, *comm_del;
  u8 comm_none;
  u8 nh_kind; /* bgp_policy_nh_t */
  ip46_address_t nh;
} bgp_rpol_entry_t;
typedef struct bgp_route_policy_t_
{
  u8 *name;
  bgp_rpol_entry_t *entries; /* by seq */
} bgp_route_policy_t;
typedef enum
{
  BGP_POLICY_PREFIX_LIST = 0,
  BGP_POLICY_COMMUNITY_LIST = 1,
  BGP_POLICY_AS_PATH_LIST = 2,
  BGP_POLICY_ROUTE_POLICY = 3, /* last: size of peer->filters */
} bgp_policy_kind_t;

/* More control-plane operations, shared by the CLI and the API */
clib_error_t *bgp_ctl_prefix_list (u8 is_add, u8 *name, bgp_plist_entry_t *entry);
clib_error_t *bgp_ctl_community_list (u8 is_add, u8 *name, bgp_clist_entry_t *entry);
clib_error_t *bgp_ctl_aspath_list (u8 is_add, u8 *name, u32 seq, u8 permit, u8 *regex);
clib_error_t *bgp_ctl_route_policy (u8 is_add, u8 *name, bgp_rpol_entry_t *entry);
clib_error_t *bgp_policy_check_entry (bgp_policy_kind_t kind, u8 *line);
void bgp_ctl_ebgp_requires_policy (u8 on);
clib_error_t *bgp_ctl_peer_filter (ip46_address_t *addr, u8 is_ip6, u8 in, bgp_policy_kind_t kind,
				   u8 *name);
clib_error_t *bgp_ctl_peer_redistribute (ip46_address_t *addr, u8 on, u8 off);
clib_error_t *bgp_ctl_peer_graceful_restart (ip46_address_t *addr, u32 on, u32 restart_time,
					     u32 stale_time);
clib_error_t *bgp_ctl_peer_ttl_security (ip46_address_t *addr, u32 hops);
clib_error_t *bgp_ctl_peer_ipv6_unicast (ip46_address_t *addr, u8 on);
clib_error_t *bgp_ctl_peer_extended_nexthop (ip46_address_t *addr, u8 on);
clib_error_t *bgp_ctl_peer_rr_client (ip46_address_t *addr, u8 on);
clib_error_t *bgp_ctl_peer_remove_private_as (ip46_address_t *addr, u8 mode);
clib_error_t *bgp_ctl_peer_local_as (ip46_address_t *addr, u32 as, u8 dual, u8 prepend_in);
clib_error_t *bgp_ctl_peer_mrai (ip46_address_t *addr, u32 secs);
void bgp_ctl_cluster_id (ip4_address_t *id);
void bgp_ctl_confed_id (u32 as);
void bgp_ctl_confed_peer (u8 is_add, u32 as);
clib_error_t *bgp_ctl_aggregate (u8 is_add, ip4_address_t *prefix, u32 len, u8 summary_only);
clib_error_t *bgp_ctl_ipv4_max_paths (u32 n, u8 relax);
clib_error_t *bgp_ctl_ipv6_max_paths (u32 n, u8 relax);
clib_error_t *bgp_ctl_dampening (u8 enable, u32 half_life, u32 reuse, u32 suppress,
				 u32 max_suppress);
void bgp_ctl_clear_dampening (void);
clib_error_t *bgp_ctl_clear_rib (u32 *n_routes);
clib_error_t *bgp_ctl_ipv6_network (u8 is_add, ip6_address_t *prefix, u32 len);
void bgp_ctl_ipv6_next_hop (ip6_address_t *nh);
void bgp_ctl_ipv6_install (u8 on);
clib_error_t *bgp_ctl_bmp_station (u8 is_add, ip46_address_t *addr, u16 port, u32 retry);
clib_error_t *bgp_ctl_rpki_cache (u8 is_add, ip46_address_t *addr, u16 port, u32 refresh, u32 retry,
				  u32 expire);
clib_error_t *bgp_ctl_rpki_roa (u8 is_add, ip4_address_t *prefix, u32 len, u32 max_len, u32 asn);
void bgp_ctl_rpki_reject_invalid (u8 on);

/* A route as a route-policy changes it */
typedef struct
{
  u32 *as_path;
  u8 *pass_attrs;
  u32 local_pref, med;
  u8 lp_set, med_set, wk;
  u8 as_set;		    /* the path had an AS_SET */
  u8 as_path_new, pass_new; /* vectors the policy allocated */
  u8 nh_kind;		    /* bgp_policy_nh_t */
  ip46_address_t nh;
} bgp_policy_route_t;
int bgp_policy_in (bgp_peer_config_t *peer, ip4_address_t *p, u8 len, bgp_rib_attrs_t *a,
		   bgp_policy_route_t *r);
int bgp_policy_out (bgp_session_t *to, ip4_address_t *p, u8 len, u32 *as_path, u8 *pass_attrs,
		    bgp_policy_route_t *r);
int bgp_policy_out_entry (bgp_session_t *to, bgp_rib_entry_t *e, bgp_policy_route_t *r);
ip4_address_t bgp_ipv4_next_hop_out (bgp_session_t *to, bgp_rib_entry_t *e, ip4_address_t *own,
				     bgp_policy_route_t *r);
u8 bgp_communities_wk (u32 *comms);
clib_error_t *bgp_ctl_peer_soft_out (ip46_address_t *addr);
void bgp_policy_route_free (bgp_policy_route_t *r);
void bgp_policy_show_peer (vlib_main_t *vm, bgp_peer_config_t *peer);
void bgp_policy_show_missing (vlib_main_t *vm, bgp_peer_config_t *peer);
int bgp_policy_missing (bgp_peer_config_t *peer, u8 is_ip6, u8 in);
int bgp_send_ipv6_announce (bgp_session_t *s, bgp_rib6_path_t *p, bgp_policy_route_t *r,
			    u32 path_id);
int bgp_ipv6_next_hop (bgp_session_t *s, bgp_rib6_path_t *p, bgp_policy_route_t *r,
		       ip6_address_t *nh);
int bgp_policy_in6 (bgp_peer_config_t *peer, bgp_rib6_path_t *a, bgp_policy_route_t *r);
int bgp_policy_out6 (bgp_session_t *to, bgp_rib6_path_t *p, bgp_policy_route_t *r);
void bgp_rib6_advertise_policy (bgp_session_t *s);
void bgp_policy_session_up (bgp_session_t *s);
void bgp_rib_advertise_policy (bgp_session_t *session);
/* Route reflection (bgp_rr.c) */
u32 bgp_cluster_id (void);
void bgp_rr_attrs (u8 *pass, u32 *originator, u8 *cluster_len, u32 **list);
int bgp_rr_may_reflect (u32 from, bgp_session_t *to);
u32 bgp_rr_put (bgp_session_t *to, u8 from_ibgp, u8 *pass, u32 peer_bgp_id, u8 *buf, u32 offset);
u32 bgp_rr_put_attrs (bgp_session_t *to, bgp_rib_entry_t *e, u8 *buf, u32 offset);

/* Graceful restart (bgp_gr.c) */
u32 bgp_gr_put_capability (bgp_session_t *s, u8 *buf, u32 offset);
void bgp_gr_parse_capability (bgp_session_t *s, u8 *v, u32 len);
void bgp_gr_parse_llgr (bgp_session_t *s, u8 *v, u32 len);
int bgp_gr_session_down (bgp_session_t *s, bgp_state_t old_state);
void bgp_gr_session_established (bgp_session_t *s);
void bgp_gr_end_of_rib (bgp_session_t *s, u16 afi, u8 safi);
void bgp_gr_tick (bgp_session_t *s, f64 now);
void bgp_gr_purge_all (bgp_session_t *s, const char *why);
u32 bgp_rib_peer_llgr (u32 peer_session_index, u32 *gone);
u32 bgp_rib6_peer_llgr (u32 session_index, u32 *gone);
u32 *bgp_route_communities (u8 *pass_attrs);
u8 *bgp_pass_with_communities (u8 *pass, u32 *comms);
/* Bits of peer_gr_afis, gr_stale, ... */
#define BGP_GR_IPV4 (1 << 0)
#define BGP_GR_EVPN (1 << 1)
#define BGP_GR_IPV6 (1 << 2)
void bgp_gr_show (vlib_main_t *vm, bgp_peer_config_t *peer, bgp_session_t *s);
const char *bgp_bfd_state_str (bgp_session_t *s);
clib_error_t *bgp_ctl_peer_bfd (ip46_address_t *addr, u8 on, u32 interval_ms, u8 multiplier);
int bgp_session_tx_flush (bgp_session_t *session);
clib_error_t *bgp_ctl_peer_set_max_ipv6_routes (ip46_address_t *addr, u32 n, u8 warning_only);
clib_error_t *bgp_ctl_peer_set_max_ipv4_routes (ip46_address_t *addr, u32 n, u8 warning_only);
clib_error_t *bgp_ctl_memory_size (u64 bytes);
void bgp_evpn_account (bgp_evpn_rib_entry_t *e, int delta);
void bgp_evpn_record_drop (bgp_evpn_rib_entry_t *route, bgp_drop_reason_t r);
int bgp_evpn_tunnel_admit (void);
void bgp_limits_tick (f64 now);
void bgp_peer_route_counts (bgp_peer_config_t *peer, u32 *accepted, u32 *imported, u32 *ipv4);
u64 bgp_peer_dropped_total (bgp_peer_config_t *peer);
void bgp_peer_stats_remove (bgp_peer_config_t *peer);
void bgp_evpn_vni_route_counts (u32 vni, u32 *routes, u64 *dropped);

/* bgp_evpn_es.c - local Ethernet Segments, DF election, BUM filter */
bgp_evpn_es_t *bgp_evpn_es_find_by_esi (const u8 *esi);
bgp_evpn_es_t *bgp_evpn_es_find_by_sw_if_index (u32 sw_if_index);
bgp_evpn_es_t *bgp_evpn_es_find_attachment (const u8 *esi, u32 bd_index);
void bgp_evpn_es_update (const u8 *esi);
void bgp_evpn_es_tunnels_changed (void);
void bgp_evpn_es_tick (f64 now);
void bgp_evpn_es_refresh_local_routes (void);
u32 *bgp_evpn_es_vnis (const u8 *esi);
uword unformat_bgp_esi (unformat_input_t *input, va_list *args);
u8 *format_bgp_esi (u8 *s, va_list *args);
u32 bgp_evpn_route_vni (bgp_evpn_route_t *r);
u32 bgp_evpn_rd_number (u32 vni);
void bgp_evpn_rib_mark_all_dirty (void);
u32 bgp_evpn_rib_count_peer (ip46_address_t *peer);
u32 bgp_evpn_resolve_vni (u32 raw_label);
bgp_vni_bd_map_t *bgp_vni_bd_map_find_by_vni (u32 vni);
void bgp_evpn_readvertise_all (void);

/* Application callbacks */
int bgp_app_rx_callback (session_t *s);
int bgp_app_tx_callback (session_t *s);
void bgp_app_session_disconnect_callback (session_t *s);
int bgp_app_session_connected_callback (u32 app_index, u32 api_context, session_t *s,
					session_error_t err);
void bgp_app_transport_closed_callback (session_t *s);
void bgp_app_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf);
void bgp_app_half_open_cleanup_callback (session_t *s);
int bgp_app_add_segment_callback (u32 client_index, u64 segment_handle);
int bgp_app_del_segment_callback (u32 client_index, u64 segment_handle);
int bgp_app_accept_callback (session_t *s);

/* An interface index from the API or a caller: ~0 (none) or one that exists.
 * Checked before it indexes any vector (a large value would grow it). */
static_always_inline clib_error_t *
bgp_check_sw_if_index (u32 sw_if_index)
{
  if (sw_if_index != ~0 && !vnet_get_sw_interface_or_null (vnet_get_main (), sw_if_index))
    return clib_error_return (0, "no interface with sw_if_index %u", sw_if_index);
  return 0;
}

/* l2input_intf_config () is not exported by libvnet; l2input_main is. */
#include <vnet/l2/l2_input.h>
static_always_inline l2_input_config_t *
bgp_l2_intf_config (u32 sw_if_index)
{
  vec_validate (l2input_main.configs, sw_if_index);
  return vec_elt_at_index (l2input_main.configs, sw_if_index);
}

/* iBGP: the peer is in our AS (RFC 4271). Uses the session's effective
 * local AS (per-peer local-as, else the global one). */
static_always_inline int
bgp_session_is_ibgp (bgp_session_t *s)
{
  return s->remote_as == s->local_as;
}

/* A peer in another member AS of our confederation (RFC 5065): internal
 * for LOCAL_PREF, MED and NEXT_HOP; its paths carry AS_CONFED_SEQUENCE. */
static_always_inline int
bgp_session_is_confed (bgp_session_t *s)
{
  bgp_main_t *bm = bgp_get_main ();
  return bm->confed_id && s->remote_as != s->local_as &&
	 vec_search (bm->confed_peers, s->remote_as) != ~0;
}

/* Do the well-known communities keep a route from this session? NO_EXPORT:
 * not out of the AS, or the confederation (RFC 1997, RFC 5065 5) */
static inline int
bgp_wk_no_export (u8 wk, bgp_session_t *to)
{
  if (bgp_session_is_ibgp (to))
    return 0;
  return (wk & BGP_WK_NO_EXPORT_SUBCONFED) ||
	 ((wk & BGP_WK_NO_EXPORT) && !bgp_session_is_confed (to));
}

/* The AS a peer uses: its own local-as, else the global one (0 in the
 * peer: follows "bgp local-as") */
static_always_inline u32
bgp_peer_local_as (bgp_peer_config_t *p)
{
  return p->local_as ? p->local_as : bgp_get_main ()->local_as;
}

static_always_inline int
bgp_peer_is_ibgp (bgp_peer_config_t *p, u32 global_local_as)
{
  return p->remote_as == (p->local_as ? p->local_as : global_local_as);
}

void bgp_evpn_dataplane_detect (bgp_main_t *bm);

/* What a command shows: address families, and routes */
#define BGP_SHOW_IPV4 1
#define BGP_SHOW_IPV6 2
#define BGP_SHOW_EVPN 4

typedef struct
{
  u8 families;
  u8 have_prefix; /* with a length: it and more specific routes; */
  u8 have_addr;	  /* without: the routes that cover the address */
  bgp_pfx_t pfx;
  ip46_address_t peer;
  u8 detail; /* why each path is or is not the best */
} bgp_show_filter_t;

/* Why a path is or is not the best (bgp_rib.c, bgp_rib6.c, bgp_evpn_route.c):
 * a path as the decision process sees it, the same for IPv4 and IPv6. */
typedef struct
{
  ip46_address_t *peer;
  u32 path_id, local_pref, as_len, med, neighbor_as, id, cluster_len;
  u32 igp_cost;
  u8 own, llgr, origin, internal;
  u8 v6; /* IPv6: our own after LOCAL_PREF; no LLGR or path ID */
} bgp_why_path_t;

u8 *bgp_why_step (u8 *s, bgp_why_path_t *x, bgp_why_path_t *y, u8 x_wins);
u8 *bgp_why_who (u8 *s, bgp_why_path_t *p);
u8 *format_bgp_rib_why (u8 *s, va_list *args);	/* rp, path index */
u8 *format_bgp_rib6_why (u8 *s, va_list *args); /* rp, path index */
u8 *format_bgp_evpn_why (u8 *s, va_list *args); /* bgp_evpn_path_t * */
/* A received EVPN path with its state: imported, best, forwarding */
/* Our MAC on a local port against the best remote path (RFC 7432 15) */
typedef enum
{
  BGP_EVPN_LOCAL_NONE,	     /* no local MAC */
  BGP_EVPN_LOCAL_LOSES,	     /* the remote path wins */
  BGP_EVPN_LOCAL_ONLY,	     /* no remote path */
  BGP_EVPN_LOCAL_HIGHER_SEQ, /* a higher MAC Mobility sequence */
  BGP_EVPN_LOCAL_LOWER_VTEP, /* the same sequence, our VTEP is lower */
} bgp_evpn_local_vs_t;
int bgp_evpn_dup_mac_frozen (u32 vni, const u8 *mac);
clib_error_t *bgp_ctl_evpn_dup_mac (u8 on, u32 max_moves, u32 time);
u32 bgp_ctl_evpn_dup_mac_clear (u32 vni, const u8 *mac);
bgp_evpn_local_vs_t bgp_evpn_l2_local_mac_vs (u32 vni, const u8 *mac, bgp_evpn_rib_entry_t *best,
					      u32 *seq, ip4_address_t *vtep);

int bgp_show_match (bgp_show_filter_t *f, const void *prefix, u8 len, u8 is_ip6,
		    ip46_address_t *peer);
clib_error_t *bgp_ctl_memory_trace (u8 on);

#endif /* included_bgp_h */
