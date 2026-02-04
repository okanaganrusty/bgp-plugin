#ifndef included_bgp_h
#define included_bgp_h

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>

/* BGP Constants */
#define BGP_PORT 179

/* Redistribute flags */
#define BGP_REDISTRIBUTE_CONNECTED (1 << 0)
#define BGP_REDISTRIBUTE_STATIC    (1 << 1)
#define BGP_VERSION 4
#define BGP_HEADER_LEN 19
#define BGP_MAX_MESSAGE_SIZE 4096
#define BGP_MARKER_SIZE 16

/* BGP Timers (in seconds) */
#define BGP_HOLD_TIME_DEFAULT 180
#define BGP_KEEPALIVE_TIME_DEFAULT 60
#define BGP_CONNECT_RETRY_TIME_DEFAULT 120

/* BGP Path Attribute Flags */
#define BGP_ATTR_FLAG_OPTIONAL 0x80
#define BGP_ATTR_FLAG_TRANSITIVE 0x40
#define BGP_ATTR_FLAG_PARTIAL 0x20
#define BGP_ATTR_FLAG_EXTENDED 0x10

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
#define BGP_CAP_MULTIPROTOCOL 1
#define BGP_CAP_ROUTE_REFRESH 2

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
  BGP_CONN_MODE_ACTIVE = 0,   /* Actively initiate connection */
  BGP_CONN_MODE_PASSIVE = 1,  /* Wait for peer to connect */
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
  BGP_ATTR_MP_REACH_NLRI = 14,
  BGP_ATTR_MP_UNREACH_NLRI = 15,
  BGP_ATTR_EXTENDED_COMMUNITIES = 16,
  BGP_ATTR_PMSI_TUNNEL = 22,
} bgp_attr_type_t;

/* EVPN Extended Community Types */
typedef enum
{
  BGP_EVPN_EXT_COM_ESI_LABEL = 0x01,
  BGP_EVPN_EXT_COM_ES_IMPORT = 0x02,
  BGP_EVPN_EXT_COM_RT = 0x02,  /* Route Target */
  BGP_EVPN_EXT_COM_ENCAP = 0x0c,
} bgp_evpn_ext_com_type_t;
/* BGP RIB Entry Source */
typedef enum
{
  BGP_RIB_SOURCE_PEER = 0,     /* Received from BGP peer */
  BGP_RIB_SOURCE_LOCAL = 1,    /* Locally configured */
  BGP_RIB_SOURCE_FIB = 2,      /* Imported from VPP FIB */
  BGP_RIB_SOURCE_STATIC = 3,   /* Static configuration */
} bgp_rib_source_t;

/* BGP RIB Entry Flags */
#define BGP_RIB_FLAG_VALID (1 << 0)      /* Route is valid */
#define BGP_RIB_FLAG_BEST (1 << 1)       /* Best path selected */
#define BGP_RIB_FLAG_ADVERTISED (1 << 2) /* Advertised to peers */
#define BGP_RIB_FLAG_FIB_INSTALLED (1 << 3) /* Installed in FIB */

/* BGP RIB Entry for IPv4 Unicast */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* Prefix information */
  ip4_address_t prefix;
  u8 prefix_len;

  /* Path attributes */
  ip4_address_t next_hop;
  u32 local_pref;
  u32 med;              /* Multi-Exit Discriminator */
  u8 origin;            /* Origin: IGP, EGP, or Incomplete */
  u32 *as_path;         /* AS path (vector of AS numbers) */

  /* Metadata */
  u32 peer_session_index; /* Source peer session (or ~0 for local) */
  bgp_rib_source_t source;
  u8 flags;             /* BGP_RIB_FLAG_* */
  f64 timestamp;        /* Time received/created */
  u32 fib_entry_index;  /* FIB entry if installed */

  /* Multi-path support */
  u32 rib_entry_index;  /* Index of this entry in RIB table */
  u32 *ecmp_group;      /* Indices of equal-cost multi-path routes */
} bgp_rib_entry_t;

/* BGP RIB Table */
typedef struct
{
  /* Hash table: key = (prefix << 8) | prefix_len, value = rib_entry_index */
  uword *prefix_hash;

  /* Pool of RIB entries */
  bgp_rib_entry_t *entries;

  /* Statistics */
  u32 n_routes;
  u32 n_best_routes;
  u32 n_fib_installed;
} bgp_rib_table_t;

/* BGP Peer Configuration */
typedef struct
{
  ip4_address_t remote_addr;
  ip4_address_t local_addr;
  u32 local_as;
  u32 remote_as;
  u16 hold_time;
  u16 keepalive_time;
  u16 connect_retry_time;
  u32 sw_if_index;
  u8 enabled;
  u8 connection_mode; /* bgp_conn_mode_t */
  u8 redistribute_flags; /* BGP_REDISTRIBUTE_* */
  u8 soft_reconfig_inbound; /* Store received routes for soft reconfiguration */
} bgp_peer_config_t;

/* BGP Extended Community (for Route Target) - defined early for use in bgp_session_t */
typedef struct
{
  u8 type;         /* Extended community type */
  u8 subtype;      /* Extended community subtype */
  u32 as;          /* AS number (2 or 4 bytes) */
  u32 val;         /* Value */
} bgp_ext_community_t;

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
  ip4_address_t local_addr;
  ip4_address_t remote_addr;
  u32 local_as;
  u32 remote_as;
  u32 remote_bgp_id;
  u32 local_bgp_id;

  /* VPP session handles */
  session_handle_t vpp_session_handle;
  u32 sw_if_index;

  /* Timers */
  u16 hold_time;
  u16 keepalive_time;
  u16 connect_retry_time;
  f64 last_keepalive_sent;
  f64 last_msg_received;
  f64 connect_retry_timer;
  f64 last_connect_attempt;
  f64 established_time;  /* When session entered ESTABLISHED state */
  f64 state_entered_time; /* When current state was entered */
  u32 timer_handle;

  /* Connection mode */
  u8 connection_mode; /* bgp_conn_mode_t */

  /* Peer configuration reference */
  u32 peer_index; /* Index into peers vector for reconnection */

  /* Reconnection tracking */
  u32 restart_count;        /* Number of times restarted due to hold timer */
  f64 next_restart_attempt; /* Time for next restart attempt */

  /* Route announcement tracking */
  u8 initial_routes_announced; /* Flag: 0 = need to announce, 1 = already announced */

  /* Capabilities */
  u8 mp_reach_ipv4_unicast;
  u8 mp_reach_ipv6_unicast;

  /* Announced routes */
  u32 *announced_prefixes; /* indices into prefix table */

  /* Adj-RIB-In: Received routes before policy (for soft-reconfiguration) */
  bgp_rib_entry_t *adj_rib_in; /* Pool of received routes */

  /* EVPN Route Targets from last received UPDATE */
  bgp_ext_community_t *received_route_targets;

  /* RX/TX buffers */
  u8 *rx_buffer;
  u32 rx_buffer_len;

} bgp_session_t;

/* BGP Announced Prefix (IPv4 Unicast) */
typedef struct
{
  ip4_address_t prefix;
  u8 prefix_len;
  ip4_address_t next_hop;
  u32 local_pref;
  u8 origin;
} bgp_prefix_t;

/* EVPN MAC/IP Advertisement Route (Type 2) */
typedef struct
{
  u8 route_type;  /* BGP_EVPN_MAC_IP_ADVERTISEMENT */
  u32 rd_hi;      /* Route Distinguisher high 32 bits */
  u32 rd_lo;      /* Route Distinguisher low 32 bits */
  u8 esi[10];     /* Ethernet Segment Identifier */
  u32 ethernet_tag;
  u8 mac_addr[6];
  u8 mac_len;     /* MAC address length in bits (48) */
  u8 ip_len;      /* IP address length (0, 32, or 128) */
  ip46_address_t ip_addr;
  u32 mpls_label; /* MPLS Label1 */
  u32 mpls_label2; /* MPLS Label2 (optional) */
  u32 vni;        /* VXLAN Network Identifier */
  ip4_address_t next_hop;
  u32 local_pref;
  u8 origin;
} bgp_evpn_mac_ip_route_t;

/* EVPN Inclusive Multicast Route (Type 3) */
typedef struct
{
  u8 route_type;  /* BGP_EVPN_INCLUSIVE_MULTICAST */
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

/* Generic EVPN Route */
typedef struct
{
  u8 route_type;
  union
  {
    bgp_evpn_mac_ip_route_t mac_ip;
    bgp_evpn_imet_route_t imet;
  };
} bgp_evpn_route_t;

/* EVPN Route Map Entry (for route targets) */
typedef struct
{
  u8 *name;                      /* Route map name */
  u32 seq;                       /* Sequence number */
  bgp_ext_community_t *rt_list;  /* List of route targets */
} bgp_evpn_route_map_t;

/* VNI to Bridge Domain Mapping */
typedef struct
{
  u32 vni;                /* VXLAN VNI */
  u32 bd_id;              /* Bridge domain ID */
  bgp_evpn_route_map_t *route_map; /* Route map to apply */
  u32 originating_if_index; /* Loopback interface index (~0 if not set) */
} bgp_vni_bd_map_t;

/* BGP Worker Thread */
typedef struct
{
  bgp_session_t *session_pool;
  svm_msg_q_t *vpp_event_queue; /**< Session layer worker mq */
} bgp_worker_t;

/* BGP Main Structure */
typedef struct
{
  /* API message ID base */
  u16 msg_id_base;

  /* VPP application index */
  u32 app_index;

  /* Listener handle */
  session_handle_t listener_handle;

  /* Worker threads */
  bgp_worker_t *wrk;

  /* Global BGP configuration */
  u32 local_as;
  u32 router_id;

  /* Peer configurations */
  bgp_peer_config_t *peers;

  /* Listener session */
  bgp_session_t *listener_pool;

  /* Announced prefixes */
  bgp_prefix_t *prefix_pool;

  /* Announced EVPN routes */
  bgp_evpn_route_t *evpn_route_pool;

  /* EVPN Route maps (for route targets) */
  bgp_evpn_route_map_t *evpn_route_maps;

  /* VNI to Bridge Domain mappings */
  bgp_vni_bd_map_t *vni_bd_maps;

  /* BGP RIB (Routing Information Base) */
  bgp_rib_table_t rib_table;

  /* FIB synchronization */
  u8 fib_sync_enabled;  /* Enable FIB -> RIB synchronization */
  u32 fib_table_id;     /* FIB table to sync (default: 0) */
  f64 last_fib_sync;    /* Last FIB sync time */

  /* Configuration flags */
  u8 enable_from_config; /* Enable BGP from startup config */

  /* Logging */
  vlib_log_class_t log_class;

} bgp_main_t;

extern bgp_main_t bgp_main;

/* Function prototypes */

/* bgp.c */
clib_error_t *bgp_enable (vlib_main_t *vm);
clib_error_t *bgp_disable (vlib_main_t *vm);
u8 *format_bgp_state (u8 *s, va_list *args);
void bgp_redistribute_connected (vlib_main_t *vm, bgp_session_t *session, bgp_peer_config_t *peer);
void bgp_store_adj_rib_in (bgp_session_t *session, ip4_address_t *prefix, u8 prefix_len,
                           ip4_address_t *next_hop, u32 local_pref, u8 origin, u32 *as_path);
bgp_evpn_route_map_t *bgp_route_map_find (u8 *name);
bgp_vni_bd_map_t *bgp_vni_bd_map_find (u32 bd_id);
void bgp_announce_evpn_type3_for_bd (vlib_main_t *vm, u32 bd_id);

/* bgp_session.c */
bgp_session_t *bgp_session_alloc (u32 thread_index);
void bgp_session_free (bgp_session_t *session);
bgp_session_t *bgp_session_get (u32 session_index, u32 thread_index);
int bgp_session_connect (vlib_main_t *vm, bgp_peer_config_t *peer);
void bgp_session_disconnect (bgp_session_t *session);
void bgp_session_state_change (bgp_session_t *session, bgp_state_t new_state);
void bgp_process_rx_data (bgp_session_t *session, u8 *data, u32 len);
int bgp_session_connect_active (vlib_main_t *vm, bgp_peer_config_t *peer);
void bgp_session_handle_connect_retry_timer (bgp_session_t *session);
u8 *format_bgp_conn_mode (u8 *s, va_list *args);

/* bgp_packet.c */
void bgp_send_open (bgp_session_t *session);
void bgp_send_keepalive (bgp_session_t *session);
void bgp_send_route_refresh (bgp_session_t *session, u16 afi, u8 safi);
void bgp_send_update_announce (bgp_session_t *session, bgp_prefix_t *prefix);
void bgp_send_evpn_update_announce (bgp_session_t *session, bgp_evpn_route_t *route);
void bgp_send_notification (bgp_session_t *session, u8 error_code, u8 error_subcode);
int bgp_parse_message (bgp_session_t *session, u8 *data, u32 len);
int bgp_parse_update (bgp_session_t *session, u8 *data, u32 len);
void bgp_send_rib_update_announce (bgp_session_t *session, bgp_rib_entry_t *entry);
void bgp_handle_route_refresh (bgp_session_t *session, u16 afi, u8 safi);

/* bgp_rib.c - RIB management */
void bgp_rib_init (bgp_main_t *bm);
void bgp_rib_cleanup (bgp_main_t *bm);
bgp_rib_entry_t *bgp_rib_add_entry (ip4_address_t *prefix, u8 prefix_len,
                                    ip4_address_t *next_hop, u32 local_pref,
                                    u8 origin, u32 *as_path, u32 peer_session_index,
                                    bgp_rib_source_t source);
int bgp_rib_delete_entry (ip4_address_t *prefix, u8 prefix_len);
bgp_rib_entry_t *bgp_rib_lookup (ip4_address_t *prefix, u8 prefix_len);
void bgp_rib_best_path_selection (void);
void bgp_rib_advertise_to_peers (bgp_rib_entry_t *entry);
void bgp_rib_install_in_fib (bgp_rib_entry_t *entry);
void bgp_rib_remove_from_fib (bgp_rib_entry_t *entry);
void bgp_rib_sync_from_fib (void);
void bgp_rib_clear_fib (void);
u8 *format_bgp_rib_entry (u8 *s, va_list *args);
u8 *format_bgp_rib_source (u8 *s, va_list *args);

/* bgp_rib.c */
bgp_rib_entry_t *bgp_rib_lookup (ip4_address_t *prefix, u8 prefix_len);
bgp_rib_entry_t *bgp_rib_add_entry (ip4_address_t *prefix, u8 prefix_len,
                                    ip4_address_t *next_hop, u32 local_pref,
                                    u8 origin, u32 *as_path, u32 peer_session_index,
                                    bgp_rib_source_t source);
int bgp_rib_delete_entry (ip4_address_t *prefix, u8 prefix_len);
void bgp_rib_best_path_selection (void);
void bgp_rib_install_best_routes (void);
void bgp_rib_advertise_to_peers (bgp_rib_entry_t *entry);
void bgp_rib_install_in_fib (bgp_rib_entry_t *entry);
void bgp_rib_remove_from_fib (bgp_rib_entry_t *entry);
void bgp_rib_cleanup_peer_routes (u32 peer_session_index);
void bgp_rib_clear_fib (void);

/* bgp_api.c */
clib_error_t *bgp_api_init (vlib_main_t *vm);
void bgp_api_send_peer_state_change (u32 peer_index, bgp_state_t state);

/* bgp_l2_mac.c - L2 MAC learning integration */
clib_error_t *bgp_l2_mac_enable (void);
clib_error_t *bgp_l2_mac_disable (void);
int bgp_l2_install_remote_mac (u32 vni, u8 *mac_addr, ip4_address_t *vtep_addr);
int bgp_l2_remove_remote_mac (u32 vni, u8 *mac_addr);

/* Application callbacks */
int bgp_app_rx_callback (session_t *s);
int bgp_app_tx_callback (session_t *s);
void bgp_app_session_disconnect_callback (session_t *s);
int bgp_app_session_connected_callback (u32 app_index, u32 api_context,
                                        session_t *s, session_error_t err);
void bgp_app_transport_closed_callback (session_t *s);
void bgp_app_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf);
void bgp_app_half_open_cleanup_callback (session_t *s);
int bgp_app_add_segment_callback (u32 client_index, u64 segment_handle);
int bgp_app_del_segment_callback (u32 client_index, u64 segment_handle);
int bgp_app_accept_callback (session_t *s);

#endif /* included_bgp_h */
