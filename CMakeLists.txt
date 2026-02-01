add_vpp_plugin(bgp
  SOURCES
  bgp.c
  bgp_session.c
  bgp_packet.c
  bgp_rib.c
  bgp_rib_openbgpd.c
  bgp_policy.c
  bgp_api.c
  bgp_node.c
  bgp_l2_mac.c

  API_FILES
  bgp.api
)
