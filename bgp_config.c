/**
 * @file
 * @brief BGP configuration from the VPP startup configuration.
 *
 * startup.conf:
 *
 *   bgp {
 *     local-as 65000
 *     router-id 10.0.0.1
 *     enable                        # start BGP; peers connect
 *
 *     limits {                      # memory guard rails (0 = no limit)
 *       max-routes-per-bd 32768
 *       max-routes 262144
 *       max-tunnels 8192
 *       min-free-memory 64          # MB of main heap kept free
 *       max-ipv4-routes 262144      # IPv4 unicast paths, all peers
 *       max-ipv6-routes 262144      # IPv6 unicast paths, all peers
 *     }
 *
 *     evpn {
 *       import-policy route-target  # default; "any" imports everything
 *       auto-rt { import any-as export as 65000 }
 *       route-map RM1 {
 *         route-target 65099:100 import
 *         route-target 10.0.0.1:7 export
 *       }
 *       vni 5000 { bd 100 originator loop0 }
 *       vni 6000 { bd 200 originator loop0 route-map RM1 }
 *       vni 7000 { bd 300 route-map none announce } # route-map none: no
 *                                   # route-map; announce: our Type 3 route
 *       l3vni 9000 { bd 500 bvi loop1 announce 10.9.0.0/16 } # Type 5
 *       es 00:11:22:33:44:55:66:77:88:99 { interface GigabitEthernet0/8/0 single-active }
 *     }
 *
 *     ipv4-unicast {                # routing tables (route-maps as above)
 *       table 0 { route-map MAIN }  # main table; default: every route
 *       table 12 { route-map RM1 install on advertise off }
 *       aggregate 10.0.0.0/8 summary-only
 *       dampening { half-life 900 reuse 750 suppress 2000 max-suppress 3600 }
 *     }
 *     ipv6-unicast { network 2001:db8::/32 next-hop auto install off }
 *     announce 192.0.2.0/24 next-hop 10.0.0.1 table 0
 *
 *     ebgp-requires-policy on       # default (RFC 8212)
 *     prefix-list CUST { seq 10 permit 192.0.2.0/24 le 32  }
 *     community-list BLUE { seq 10 permit 65000:100 }
 *     as-path-list TRANSIT { seq 10 permit _65010_ }
 *     route-policy OUT { seq 10 permit match prefix-list CUST set med 50 }
 *     rpki {
 *       cache 10.0.0.9 port 3323 refresh 600
 *       roa 192.0.2.0/24 max-length 24 origin-as 65001
 *       reject-invalid on
 *     }
 *     bmp { station 10.0.0.8 port 11019 retry 30 }
 *
 *     peer 10.0.0.2 {
 *       remote-as 65001
 *       mode active                 # or passive
 *       hold-time 90
 *       connect-retry 30
 *       local 10.0.0.1  local-as 65000  interface GigabitEthernet0/8/0
 *       dual-as prepend-inbound     # with local-as, see the CLI
 *       in prefix-list CUST         # in | out, prefix-list | community-list |
 *       out route-policy OUT        # route-policy
 *       mrai 5
 *       add-path l2vpn-evpn receive # receive | send | both
 *       add-path ipv4-unicast both  # receive | send | both (RFC 7911)
 *       add-path ipv6-unicast both  # the same, for IPv6 unicast
 *       default-originate           # send it 0.0.0.0/0; "default-originate
 *                                   # ipv6-unicast" for ::/0
 *       ipv6-unicast                # IPv6 unicast (RFC 4760, 2545)
 *       extended-nexthop            # IPv4 with IPv6 next hops (RFC 8950)
 *       ttl-security hops 1         # GTSM (RFC 5082)
 *       password <secret>           # TCP-MD5 (RFC 2385), VPP 27.02
 *       tcp-ao { send-id 1 recv-id 1 secret <text> }  # RFC 5925; repeat
 *       soft-reconfiguration inbound
 *       max-routes 100000 warning-only
 *       max-ipv4-routes 50000       # [ipv4-warning-only]
 *       max-ipv6-routes 50000       # [ipv6-warning-only]
 *       bfd                         # [bfd-interval <ms>] [bfd-multiplier <n>]
 *       no-graceful-restart         # [gr-restart-time <s>] [gr-stale-time <s>]
 *       route-reflector-client
 *       remove-private-as           # [all]: to eBGP, see the CLI
 *       local-pref 200              # sent to iBGP, given to eBGP routes
 *       next-hop-self               # IPv4: our address as next hop
 *       enforce-first-as off        # eBGP, default on
 *       allowas-in 1                # accept our AS once in a path
 *       update-source loop0         # or an address: source address and next hop self
 *       ipv4-unicast off            # address families (both on by default)
 *       l2vpn-evpn on
 *       disable                     # configure but do not connect
 *     }
 *     peer-group LEAVES {           # what a peer { } has, but "disable", and:
 *       remote-as 65010
 *       member 10.0.0.3             # a static member (repeat)
 *       listen-range 10.1.0.0/16 limit 100  # dynamic neighbors (repeat)
 *     }
 *
 *     memory-size 256               # MB, BGP heap (IPv4 RIB, sessions)
 *     ipv4-maximum-paths 4          # ECMP [relax]
 *     cluster-id 10.0.0.1           # route reflection (default: router-id)
 *     confederation-identifier 100  # RFC 5065; local-as is the member AS
 *     confederation-peer 65003      # another member AS (repeat)
 *     startup-retry-timeout 60      # seconds, see below
 *   }
 *
 * The stanza is parsed and checked at startup (a mistake stops VPP with an
 * error), then turned into the equivalent CLI commands, in dependency order:
 * limits, local-as/router-id, lists and route-policies, EVPN, our routes,
 * peer groups and peers each with its filters, enable, peer connect. The
 * bgp-startup-config process runs them after the main loop starts. A command
 * that fails (typically because an interface or bridge domain does not exist
 * yet, e.g. it is created by a startup-config script) is retried every second
 * until startup-retry-timeout, then logged as an error. No session comes up
 * before its filters are in place: BGP is not enabled until the lists,
 * route-policies, RPKI settings and peer groups are applied. "show bgp startup-config"
 * lists every command and its result.
 */

#include <bgp_evpn/bgp.h>

/* A number, or nothing for 0 (optional keywords) */
static u8 *
format_bgp_cfg_u32 (u8 *s, va_list *va)
{
  u32 v = va_arg (*va, u32);
  return v ? format (s, "%u", v) : s;
}

/* A startup line, or a peer group's setting, as shown and logged: without
 * secrets */
u8 *
format_bgp_cfg_line (u8 *s, va_list *args)
{
  static const char pw[] = "bgp peer password ", sec[] = " secret ",
		    set[] = "password ", grp[] = "bgp peer-group ",
		    conf[] = " config password ";
  u8 *l = va_arg (*args, u8 *);
  u32 n = vec_len (l), i = 0, words = 0;

  if (n > sizeof (grp) - 1 && !memcmp (l, grp, sizeof (grp) - 1))
    {
      for (i = sizeof (grp) - 1; i < n && l[i] != ' '; i++)
	; /* the name */
      if (n > i + sizeof (conf) - 1 && !memcmp (l + i, conf, sizeof (conf) - 1))
	return format (s, "%.*s%s<hidden>", i, l, conf);
    }

  if (n > sizeof (pw) - 1 && !memcmp (l, pw, sizeof (pw) - 1))
    {
      for (i = sizeof (pw) - 1; i < n && l[i] != ' '; i++)
	; /* the address */
      return format (s, "%.*s <hidden>", i, l);
    }
  if (n > sizeof (set) - 1 && !memcmp (l, set, sizeof (set) - 1))
    return format (s, "%s<hidden>", set);
  for (i = 0; i + sizeof (sec) - 1 < n; i++)
    if (!memcmp (l + i, sec, sizeof (sec) - 1))
      {
	words = i + sizeof (sec) - 1;
	for (i = words; i < n && l[i] != ' '; i++)
	  ;
	return format (s, "%.*s<hidden>%.*s", words, l, n - i, l + i);
      }
  return format (s, "%v", l);
}

static void
bgp_cfg_add (char *fmt, ...)
{
  bgp_main_t *bm = bgp_get_main ();
  va_list va;
  u8 *line;

  va_start (va, fmt);
  line = va_format (0, fmt, &va);
  va_end (va);
  vec_add1 (bm->startup_lines, line);
  vec_add1 (bm->startup_status, format (0, "pending"));
}

/* A line that "bgp enable" waits for */
static void
bgp_cfg_gate (void)
{
  bgp_main_t *bm = bgp_get_main ();

  bm->startup_gate =
    clib_bitmap_set (bm->startup_gate, vec_len (bm->startup_lines) - 1, 1);
}

/* prefix-list, community-list, as-path-list or route-policy
 * <name> { seq <n> ... seq <n> ... }: one CLI line for each seq. The entries
 * are checked now, so a mistake stops VPP. */
static clib_error_t *
bgp_cfg_policy (bgp_policy_kind_t kind, char *what, u8 *name,
		unformat_input_t *in)
{
  clib_error_t *err = 0;
  u8 *line = 0, *tok = 0;
  u32 n = 0;

  while (!err)
    {
      u8 end = !unformat (in, "%v", &tok);
      u8 seq = !end && vec_len (tok) == 3 && !memcmp (tok, "seq", 3);

      if ((end || seq) && line)
	{
	  if ((err = bgp_policy_check_entry (kind, line)))
	    {
	      clib_error_t *e = clib_error_return (0, "bgp %s '%v': %U", what, line,
						   format_clib_error, err);
	      clib_error_free (err);
	      err = e;
	      break;
	    }
	  bgp_cfg_add ("bgp %s %v", what, line);
	  bgp_cfg_gate ();
	  vec_free (line);
	  n++;
	}
      if (end)
	break;
      if (!seq && !line)
	err = clib_error_return (0, "bgp %s %v: 'seq' expected, not '%v'", what,
				 name, tok);
      else
	line = seq ? format (0, "%v seq", name) : format (line, " %v", tok);
      vec_free (tok);
    }
  if (!err && !n)
    err = clib_error_return (0, "bgp %s %v: no entries", what, name);
  vec_free (line);
  vec_free (tok);
  return err;
}

/* rpki { cache <ip> [port <n>] [refresh <s>] [retry <s>] [expire <s>]
 *	  roa <prefix>/<len> [max-length <n>] origin-as <as>
 *	  reject-invalid on|off } */
static clib_error_t *
bgp_cfg_rpki (unformat_input_t *in)
{
  ip4_address_t a;
  u32 len, v, max, as;
  u8 *s;

  while (unformat_check_input (in) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (in, "cache %U", unformat_ip4_address, &a))
	{
	  s = format (0, "bgp rpki cache %U", format_ip4_address, &a);
	  while (1)
	    if (unformat (in, "port %u", &v))
	      s = format (s, " port %u", v);
	    else if (unformat (in, "refresh %u", &v))
	      s = format (s, " refresh %u", v);
	    else if (unformat (in, "retry %u", &v))
	      s = format (s, " retry %u", v);
	    else if (unformat (in, "expire %u", &v))
	      s = format (s, " expire %u", v);
	    else
	      break;
	  bgp_cfg_add ("%v", s);
	  vec_free (s);
	}
      else if (unformat (in, "roa %U/%u", unformat_ip4_address, &a, &len))
	{
	  max = len;
	  (void) unformat (in, "max-length %u", &max);
	  if (!unformat (in, "origin-as %u", &as) || len > 32 || max < len ||
	      max > 32)
	    return clib_error_return (0, "bgp rpki roa %U/%u: need [max-length "
				      "<n>] origin-as <as>",
				      format_ip4_address, &a, len);
	  bgp_cfg_add ("bgp rpki roa %U/%u max-length %u origin-as %u",
		       format_ip4_address, &a, len, max, as);
	}
      else if (unformat (in, "reject-invalid on"))
	bgp_cfg_add ("bgp rpki reject-invalid on");
      else if (unformat (in, "reject-invalid off"))
	bgp_cfg_add ("bgp rpki reject-invalid off");
      else
	return clib_error_return (0, "bgp rpki: unknown '%U'",
				  format_unformat_error, in);
      bgp_cfg_gate ();
    }
  return 0;
}

/* bmp { station <ip> [port <n>] [retry <s>] ... } */
static clib_error_t *
bgp_cfg_bmp (unformat_input_t *in)
{
  ip4_address_t a;
  u32 port, retry;

  while (unformat_check_input (in) != UNFORMAT_END_OF_INPUT)
    {
      port = retry = 0;
      if (!unformat (in, "station %U", unformat_ip4_address, &a))
	return clib_error_return (0, "bgp bmp: unknown '%U'",
				  format_unformat_error, in);
      while (unformat (in, "port %u", &port) || unformat (in, "retry %u", &retry))
	;
      bgp_cfg_add ("bgp bmp station %U%s%U%s%U", format_ip4_address, &a,
		   port ? " port " : "", format_bgp_cfg_u32, port,
		   retry ? " retry " : "", format_bgp_cfg_u32, retry);
    }
  return 0;
}

/* ipv6-unicast { network <p>/<len> ... next-hop <ip6>|auto install on|off
 *                maximum-paths <n> [relax] } */
static clib_error_t *
bgp_cfg_ipv6 (unformat_input_t *in)
{
  ip6_address_t a;
  u32 len;

  while (unformat_check_input (in) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (in, "network %U/%u", unformat_ip6_address, &a, &len) &&
	  len <= 128)
	bgp_cfg_add ("bgp ipv6-unicast network %U/%u", format_ip6_address, &a,
		     len);
      else if (unformat (in, "next-hop auto"))
	bgp_cfg_add ("bgp ipv6-unicast next-hop auto");
      else if (unformat (in, "next-hop %U", unformat_ip6_address, &a))
	bgp_cfg_add ("bgp ipv6-unicast next-hop %U", format_ip6_address, &a);
      else if (unformat (in, "maximum-paths %u relax", &len))
	bgp_cfg_add ("bgp ipv6-unicast maximum-paths %u relax", len);
      else if (unformat (in, "maximum-paths %u", &len))
	bgp_cfg_add ("bgp ipv6-unicast maximum-paths %u", len);
      else if (unformat (in, "install on"))
	bgp_cfg_add ("bgp ipv6-unicast install on");
      else if (unformat (in, "install off"))
	bgp_cfg_add ("bgp ipv6-unicast install off");
      else
	return clib_error_return (0, "bgp ipv6-unicast: unknown '%U'",
				  format_unformat_error, in);
    }
  return 0;
}

/* "encap vxlan", "encap mpls" or "label <n>" of a VNI or L3VNI: appended to
 * the CLI line as it is */
static uword
unformat_bgp_cfg_encap (unformat_input_t *in, va_list *args)
{
  u8 **extra = va_arg (*args, u8 **);
  u32 label;

  if (unformat (in, "encap vxlan"))
    *extra = format (*extra, " encap vxlan");
  else if (unformat (in, "encap mpls"))
    *extra = format (*extra, " encap mpls");
  else if (unformat (in, "label %u", &label))
    *extra = format (*extra, " label %u", label);
  else
    return 0;
  return 1;
}

/* vni <n> { bd <id> [originator <if>] [route-map <name>]
 *	     [encap mpls [label <n>]] [announce] [arp-suppress] } */
static clib_error_t *
bgp_cfg_vni (u32 vni, unformat_input_t *in)
{
  u32 bd = 0;
  u8 *orig = 0, *rm = 0, *extra = 0, announce = 0;

  while (unformat_check_input (in) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (in, "bd %u", &bd))
	;
      else if (unformat (in, "announce"))
	announce = 1;
      else if (unformat (in, "arp-suppress"))
	extra = format (extra, " arp-suppress on");
      else if (unformat (in, "originator %v", &orig))
	extra = format (extra, " originator %v", orig);
      else if (unformat (in, "route-map %v", &rm))
	extra = format (extra, " route-map %v", rm);
      else if (unformat (in, "%U", unformat_bgp_cfg_encap, &extra))
	;
      else
	{
	  vec_free (extra);
	  return clib_error_return (0, "bgp evpn vni %u: unknown '%U'", vni,
				    format_unformat_error, in);
	}
      vec_free (orig);
      vec_free (rm);
    }
  if (!bd)
    {
      vec_free (extra);
      return clib_error_return (0, "bgp evpn vni %u: bd required", vni);
    }
  bgp_cfg_add ("bgp l2vpn evpn vni %u bd %u%v", vni, bd, extra);
  if (announce)
    bgp_cfg_add ("bgp l2vpn evpn announce bd %u", bd);
  vec_free (extra);
  return 0;
}

static clib_error_t *
bgp_cfg_evpn (unformat_input_t *in, u8 ***es_lines)
{
  unformat_input_t sub;
  clib_error_t *err = 0;
  u32 vni;
  u8 esi[10];
  u8 *rm_name = 0;
  bgp_ext_community_t prev_rt;

  while (unformat_check_input (in) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (in, "auto-rt %U", unformat_vlib_cli_sub_input, &sub))
	{
	  u8 imp = 0, exp = 0, any_as = 0;
	  u32 as = 0;
	  while (unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	    {
	      if (unformat (&sub, "import"))
		imp = 1;
	      else if (unformat (&sub, "export"))
		exp = 1;
	      else if (unformat (&sub, "as %u", &as))
		;
	      else if (unformat (&sub, "any-as"))
		any_as = imp = 1;
	      else
		return clib_error_return (0, "bgp evpn auto-rt: unknown '%U'",
					  format_unformat_error, &sub);
	    }
	  unformat_free (&sub);
	  if (!imp && !exp)
	    imp = exp = 1;
	  u8 *as_s = as ? format (0, " as %u", as) : 0;
	  bgp_cfg_add ("bgp l2vpn evpn auto-rt enable%s%s%s%v", imp ? " import" : "",
		       any_as ? " any-as" : "", exp ? " export" : "", as_s);
	  vec_free (as_s);
	}
      else if (unformat (in, "import-policy any"))
	bgp_cfg_add ("bgp l2vpn evpn import-policy any");
      else if (unformat (in, "import-policy route-target"))
	bgp_cfg_add ("bgp l2vpn evpn import-policy route-target");
      else if (unformat (in, "route-map %v %U", &rm_name,
			 unformat_vlib_cli_sub_input, &sub))
	{
	  /* route-map <name> { route-target <rt> [import|export|both] ... } */
	  bgp_ext_community_t rt;
	  u8 have = 0;
	  char *dir = "both";
	  while (unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	    {
	      if (unformat (&sub, "route-target %U", unformat_bgp_rt, &rt))
		{
		  if (have)
		    bgp_cfg_add ("bgp l2vpn evpn route-map %v route-target %U %s",
				 rm_name, format_bgp_rt, &prev_rt, dir);
		  prev_rt = rt;
		  have = 1;
		  dir = "both";
		}
	      else if (unformat (&sub, "import"))
		dir = "import";
	      else if (unformat (&sub, "export"))
		dir = "export";
	      else if (unformat (&sub, "both"))
		dir = "both";
	      else
		{
		  err = clib_error_return (0, "bgp evpn route-map %v: unknown "
					      "'%U'", rm_name,
					   format_unformat_error, &sub);
		  unformat_free (&sub);
		  vec_free (rm_name);
		  return err;
		}
	    }
	  if (have)
	    bgp_cfg_add ("bgp l2vpn evpn route-map %v route-target %U %s", rm_name,
			 format_bgp_rt, &prev_rt, dir);
	  unformat_free (&sub);
	  vec_free (rm_name);
	}
      else if (unformat (in, "vni %u %U", &vni, unformat_vlib_cli_sub_input, &sub))
	{
	  err = bgp_cfg_vni (vni, &sub);
	  unformat_free (&sub);
	  if (err)
	    return err;
	}
      else if (unformat (in, "l3vni %u %U", &vni, unformat_vlib_cli_sub_input,
			 &sub))
	{
	  u32 bd = 0, len;
	  u8 *bvi = 0, *extra = 0, **pfx, **ann = 0;
	  ip46_address_t a;
	  while (unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	    {
	      if (unformat (&sub, "bd %u", &bd))
		;
	      else if (unformat (&sub, "bvi %v", &bvi))
		;
	      else if (unformat (&sub, "announce %U/%u", unformat_ip4_address,
				 &a.ip4, &len))
		vec_add1 (ann, format (0, "%U/%u", format_ip4_address, &a.ip4, len));
	      else if (unformat (&sub, "announce %U/%u", unformat_ip6_address,
				 &a.ip6, &len))
		vec_add1 (ann, format (0, "%U/%u", format_ip6_address, &a.ip6, len));
	      else if (unformat (&sub, "%U", unformat_bgp_cfg_encap, &extra))
		;
	      else
		{
		  err = clib_error_return (0, "bgp evpn l3vni %u: unknown '%U'",
					   vni, format_unformat_error, &sub);
		  break;
		}
	    }
	  unformat_free (&sub);
	  if (!err && (!bd || !bvi))
	    err = clib_error_return (0, "bgp evpn l3vni %u: bd and bvi "
					"required", vni);
	  if (err)
	    {
	      vec_foreach (pfx, ann)
		vec_free (*pfx);
	      vec_free (ann);
	      vec_free (bvi);
	      vec_free (extra);
	      return err;
	    }
	  bgp_cfg_add ("bgp l2vpn evpn l3vni %u bd %u bvi %v%v", vni, bd, bvi,
		       extra);
	  vec_foreach (pfx, ann)
	    {
	      bgp_cfg_add ("bgp evpn announce prefix %v l3vni %u", *pfx, vni);
	      vec_free (*pfx);
	    }
	  vec_free (ann);
	  vec_free (bvi);
	  vec_free (extra);
	}
      else if (unformat (in, "es %U %U", unformat_bgp_esi, esi,
			 unformat_vlib_cli_sub_input, &sub))
	{
	  u8 *intf = 0, sa = 0, alg = 0, have_alg = 0, have_pref = 0;
	  u32 pref = BGP_EVPN_DF_DEFAULT_PREF;
	  while (unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	    {
	      if (unformat (&sub, "interface %v", &intf))
		;
	      else if (unformat (&sub, "single-active"))
		sa = 1;
	      else if (unformat (&sub, "all-active"))
		sa = 0;
	      else if (unformat (&sub, "df-algorithm %U",
				 unformat_bgp_evpn_df_alg, &alg))
		have_alg = 1;
	      else if (unformat (&sub, "df-preference %u", &pref) &&
		       pref <= 65535)
		have_pref = 1;
	      else
		return clib_error_return (0, "bgp evpn es: unknown '%U'",
					  format_unformat_error, &sub);
	    }
	  unformat_free (&sub);
	  if (!intf)
	    return clib_error_return (0, "bgp evpn es: interface required");
	  if (have_pref && !have_alg)
	    {
	      vec_free (intf);
	      return clib_error_return (0, "bgp evpn es: df-preference needs "
					   "df-algorithm");
	    }
	  /* ES after the VNI maps: the attachment's BD needs its VNI. */
	  vec_add1 (*es_lines, format (0, "bgp l2vpn evpn es %U interface %v%s",
				       format_bgp_esi, esi, intf,
				       sa ? " single-active" : ""));
	  if (have_alg)
	    vec_add1 (*es_lines,
		      format (0, "bgp l2vpn evpn es %U df-algorithm %U "
			      "df-preference %u",
			      format_bgp_esi, esi, format_bgp_evpn_df_alg,
			      (u32) alg, pref));
	  vec_free (intf);
	}
      else
	return clib_error_return (0, "bgp evpn: unknown '%U'",
				  format_unformat_error, in);
    }
  return 0;
}

/* ipv4-unicast { table <id> { [route-map <name>] [install on|off]
 * [advertise on|off] } ... aggregate <p>/<len> [summary-only] ...
 * dampening [{ half-life <s> reuse <n> suppress <n> max-suppress <s> }] } */
static clib_error_t *
bgp_cfg_ipv4 (unformat_input_t *in)
{
  clib_error_t *err = 0;
  unformat_input_t sub;
  u32 id;

  while (!err && unformat_check_input (in) != UNFORMAT_END_OF_INPUT)
    {
      u8 *rm = 0, *opts = 0;
      ip4_address_t a;
      u32 len, v;

      if (unformat (in, "aggregate %U/%u", unformat_ip4_address, &a, &len))
	{
	  if (len > 32)
	    return clib_error_return (0, "bgp ipv4-unicast aggregate: bad prefix "
					 "length %u", len);
	  bgp_cfg_add ("bgp ipv4-unicast aggregate %U/%u%s", format_ip4_address, &a,
		       len, unformat (in, "summary-only") ? " summary-only" : "");
	  continue;
	}
      if (unformat (in, "dampening %U", unformat_vlib_cli_sub_input, &sub))
	{
	  while (unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	    if (unformat (&sub, "half-life %u", &v))
	      opts = format (opts, " half-life %u", v);
	    else if (unformat (&sub, "reuse %u", &v))
	      opts = format (opts, " reuse %u", v);
	    else if (unformat (&sub, "max-suppress %u", &v))
	      opts = format (opts, " max-suppress %u", v);
	    else if (unformat (&sub, "suppress %u", &v))
	      opts = format (opts, " suppress %u", v);
	    else
	      {
		err = clib_error_return (0, "bgp ipv4-unicast dampening: unknown "
					 "'%U'", format_unformat_error, &sub);
		break;
	      }
	  unformat_free (&sub);
	  if (!err)
	    bgp_cfg_add ("bgp ipv4-unicast dampening%v", opts);
	  vec_free (opts);
	  continue;
	}
      if (unformat (in, "dampening"))
	{
	  bgp_cfg_add ("bgp ipv4-unicast dampening");
	  continue;
	}
      if (!unformat (in, "table %u %U", &id, unformat_vlib_cli_sub_input, &sub))
	return clib_error_return (0, "bgp ipv4-unicast: unknown '%U'",
				  format_unformat_error, in);
      while (!err && unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	{
	  if (unformat (&sub, "route-map %v", &rm))
	    {
	      opts = format (opts, " route-map %v", rm);
	      vec_free (rm);
	    }
	  else if (unformat (&sub, "install on"))
	    opts = format (opts, " install on");
	  else if (unformat (&sub, "install off"))
	    opts = format (opts, " install off");
	  else if (unformat (&sub, "advertise on"))
	    opts = format (opts, " advertise on");
	  else if (unformat (&sub, "advertise off"))
	    opts = format (opts, " advertise off");
	  else
	    err = clib_error_return (0, "bgp ipv4-unicast table %u: unknown '%U'",
				     id, format_unformat_error, &sub);
	}
      unformat_free (&sub);
      if (!err)
	bgp_cfg_add ("bgp ipv4-unicast table %u%v", id, opts);
      vec_free (opts);
    }
  return err;
}

static const char *bgp_cfg_filters[] = { "prefix-list", "community-list",
					 "route-policy" };
#define BGP_CFG_N_FILTERS ARRAY_LEN (bgp_cfg_filters)

/* in|out prefix-list|community-list|route-policy <name> */
static uword
unformat_bgp_cfg_filter (unformat_input_t *in, va_list *args)
{
  u32 *out = va_arg (*args, u32 *);
  u32 *kind = va_arg (*args, u32 *);
  u8 **name = va_arg (*args, u8 **);

  if (unformat (in, "in"))
    *out = 0;
  else if (unformat (in, "out"))
    *out = 1;
  else
    return 0;
  for (int k = 0; k < BGP_CFG_N_FILTERS; k++)
    if (unformat (in, bgp_cfg_filters[k]))
      {
	*kind = k;
	return unformat (in, "%v", name);
      }
  return 0;
}

/* members, ranges: a peer group's, else 0 */
static clib_error_t *
bgp_cfg_peer (ip46_address_t *addr, unformat_input_t *in, u8 ***connect,
	      ip46_address_t **members, u8 ***ranges)
{
  u32 ras = 0, las = 0, hold = ~0, retry = ~0, maxr = ~0, v;
  u32 lp = ~0, allowas = ~0, maxr4 = ~0, maxr6 = ~0, bfd_int = 0, bfd_mult = 0;
  u8 bfd = 0, gr_off = 0, rrc = 0, rcon = 0, rsta = 0;
  u32 gr_rt = ~0, gr_st = ~0;
  u8 warn4 = 0, warn6 = 0;
  u8 nhs = 0, efa = 2; /* 2: not given */
  ip46_address_t local = { 0 };
  u8 *intf = 0, *mode = 0, *addpath = 0, *addpath4 = 0, *addpath6 = 0, soft = 0, v6 = 0,
     enh = 0, warn = 0, disabled = 0, dflt4 = 0, dflt6 = 0;
  u32 gtsm = 0;
  u8 *password = 0, **aos = 0, **aop;
  unformat_input_t ao;
  u8 rpa = 0;
  u8 *usrc = 0, afi4 = 2, afie = 2; /* 2: not given */
  u8 *filters[2][2][BGP_CFG_N_FILTERS] = {}, dual = 0, prep_in = 0;
  u32 out, kind;
  u32 mrai = ~0;
  u8 *add, *name = 0;
  ip46_address_t member;
  clib_error_t *err;

  while (unformat_check_input (in) != UNFORMAT_END_OF_INPUT)
    {
      if (members && unformat (in, "member %U", unformat_bgp_addr, &member))
	vec_add1 (*members, member);
      else if (ranges && unformat (in, "listen-range %v limit %u", &name, &v))
	{
	  vec_add1 (*ranges, format (0, "%v limit %u", name, v));
	  vec_free (name);
	}
      else if (ranges && unformat (in, "listen-range %v", &name))
	vec_add1 (*ranges, name), name = 0;
      else if (unformat (in, "remote-as %u", &ras))
	;
      else if (unformat (in, "local-as %u", &las))
	;
      else if (unformat (in, "dual-as"))
	dual = 1;
      else if (unformat (in, "prepend-inbound"))
	prep_in = 1;
      else if (unformat (in, "mrai %u", &mrai))
	;
      else if (unformat (in, "ipv6-unicast %U", unformat_bgp_cfg_filter, &out, &kind,
			 &name) ||
	       unformat (in, "ipv6-unicast"))
	{
	  v6 = 1;
	  if (name)
	    filters[1][out][kind] = name, name = 0;
	}
      else if (unformat (in, "%U", unformat_bgp_cfg_filter, &out, &kind, &name))
	filters[0][out][kind] = name, name = 0;
      else if (unformat (in, "local %U", unformat_bgp_addr, &local))
	;
      else if (unformat (in, "interface %v", &intf))
	;
      else if (unformat (in, "mode active"))
	mode = (u8 *) "active";
      else if (unformat (in, "mode passive"))
	mode = (u8 *) "passive";
      else if (unformat (in, "hold-time %u", &hold))
	;
      else if (unformat (in, "connect-retry %u", &retry))
	;
      else if (unformat (in, "add-path l2vpn-evpn receive"))
	addpath = (u8 *) "receive";
      else if (unformat (in, "add-path l2vpn-evpn send"))
	addpath = (u8 *) "send";
      else if (unformat (in, "add-path l2vpn-evpn both"))
	addpath = (u8 *) "both";
      else if (unformat (in, "add-path ipv4-unicast receive"))
	addpath4 = (u8 *) "receive";
      else if (unformat (in, "add-path ipv4-unicast send"))
	addpath4 = (u8 *) "send";
      else if (unformat (in, "add-path ipv4-unicast both"))
	addpath4 = (u8 *) "both";
      else if (unformat (in, "add-path ipv6-unicast receive"))
	addpath6 = (u8 *) "receive";
      else if (unformat (in, "add-path ipv6-unicast send"))
	addpath6 = (u8 *) "send";
      else if (unformat (in, "add-path ipv6-unicast both"))
	addpath6 = (u8 *) "both";
      else if (unformat (in, "default-originate ipv6-unicast"))
	dflt6 = 1;
      else if (unformat (in, "default-originate ipv4-unicast") ||
	       unformat (in, "default-originate"))
	dflt4 = 1;
      else if (unformat (in, "extended-nexthop"))
	enh = 1;
      else if (unformat (in, "ttl-security hops %u", &gtsm))
	;
      else if (!bgp_auth_supported () &&
	       (unformat (in, "password") || unformat (in, "tcp-ao")))
	{
	  /* Never bring a peer up without the protection it should have */
	  err = clib_error_return (0, "peer %U: this VPP has no TCP-MD5 and "
				      "TCP-AO (it needs 27.02)",
				   format_bgp_addr, addr);
	  goto bad;
	}
      else if (unformat (in, "password %v", &name))
	password = name, name = 0;
      else if (unformat (in, "tcp-ao %U", unformat_vlib_cli_sub_input, &ao))
	{
	  u8 *line = 0, *word;
	  while (unformat (&ao, "%v", &word))
	    {
	      line = format (line, " %v", word);
	      vec_free (word);
	    }
	  unformat_free (&ao);
	  vec_add1 (aos, line);
	}
      else if (unformat (in, "soft-reconfiguration inbound"))
	soft = 1;
      else if (unformat (in, "max-routes %u", &v))
	maxr = v;
      else if (unformat (in, "warning-only"))
	warn = 1;
      else if (unformat (in, "max-ipv4-routes %u", &v))
	maxr4 = v;
      else if (unformat (in, "max-ipv6-routes %u", &v))
	maxr6 = v;
      else if (unformat (in, "bfd-interval %u", &v))
	bfd_int = v;
      else if (unformat (in, "bfd-multiplier %u", &v))
	bfd_mult = v;
      else if (unformat (in, "bfd"))
	bfd = 1;
      else if (unformat (in, "no-graceful-restart"))
	gr_off = 1;
      else if (unformat (in, "redistribute connected"))
	rcon = 1;
      else if (unformat (in, "redistribute static"))
	rsta = 1;
      else if (unformat (in, "route-reflector-client"))
	rrc = 1;
      else if (unformat (in, "remove-private-as all"))
	rpa = 2;
      else if (unformat (in, "remove-private-as"))
	rpa = 1;
      else if (unformat (in, "gr-restart-time %u", &v))
	gr_rt = v;
      else if (unformat (in, "gr-stale-time %u", &v))
	gr_st = v;
      else if (unformat (in, "ipv4-warning-only"))
	warn4 = 1;
      else if (unformat (in, "ipv6-warning-only"))
	warn6 = 1;
      else if (unformat (in, "update-source %v", &usrc))
	;
      else if (unformat (in, "ipv4-unicast on"))
	afi4 = 1;
      else if (unformat (in, "ipv4-unicast off"))
	afi4 = 0;
      else if (unformat (in, "l2vpn-evpn on"))
	afie = 1;
      else if (unformat (in, "l2vpn-evpn off"))
	afie = 0;
      else if (unformat (in, "local-pref %u", &v))
	lp = v;
      else if (unformat (in, "next-hop-self"))
	nhs = 1;
      else if (unformat (in, "enforce-first-as on"))
	efa = 1;
      else if (unformat (in, "enforce-first-as off"))
	efa = 0;
      else if (unformat (in, "allowas-in %u", &v))
	allowas = v;
      else if (!members && unformat (in, "disable"))
	disabled = 1;
      else
	{
	  err = clib_error_return (0, "bgp peer %U: unknown '%U'",
				   format_bgp_addr, addr, format_unformat_error,
				   in);
	  goto bad;
	}
    }
  if (!ras)
    {
      err = clib_error_return (0, "bgp peer %U: remote-as required",
			       format_bgp_addr, addr);
      goto bad;
    }
  if ((dual || prep_in) && !las)
    {
      err = clib_error_return (0, "bgp peer %U: dual-as and prepend-inbound "
				  "need local-as", format_bgp_addr, addr);
      goto bad;
    }

  add = format (0, "bgp peer add remote %U remote-as %u", format_bgp_addr,
		addr, ras);
  if (las)
    add = format (add, " local-as %u", las);
  if (!ip46_address_is_zero (&local))
    add = format (add, " local %U", format_bgp_addr, &local);
  if (intf)
    add = format (add, " interface %v", intf);
  if (mode)
    add = format (add, " mode %s", mode);
  if (hold != ~0)
    add = format (add, " hold-time %u", hold);
  if (retry != ~0)
    add = format (add, " connect-retry %u", retry);
  if (lp != ~0)
    add = format (add, " local-pref %u", lp);
  if (nhs)
    add = format (add, " next-hop-self");
  if (efa != 2)
    add = format (add, " enforce-first-as %s", efa ? "on" : "off");
  if (allowas != ~0)
    add = format (add, " allowas-in %u", allowas);
  /* An interface that does not exist yet (a loopback created later at
   * startup) makes this line pending; it is retried until it exists. */
  if (usrc)
    add = format (add, " update-source %v", usrc);
  if (afi4 != 2)
    add = format (add, " ipv4-unicast %s", afi4 ? "on" : "off");
  if (afie != 2)
    add = format (add, " l2vpn-evpn %s", afie ? "on" : "off");
  vec_free (usrc);
  bgp_cfg_add ("%v", add);
  vec_free (add);
  vec_free (intf);

  /* First, so that the peer is never without its filters */
  for (int af = 0; af < 2; af++)
    for (out = 0; out < 2; out++)
      for (kind = 0; kind < BGP_CFG_N_FILTERS; kind++)
	if (filters[af][out][kind])
	  {
	    bgp_cfg_add ("bgp peer filter %U %s %s %s %v", format_bgp_addr, addr,
			 af ? "ipv6-unicast" : "ipv4-unicast", out ? "out" : "in",
			 bgp_cfg_filters[kind], filters[af][out][kind]);
	    vec_free (filters[af][out][kind]);
	  }
  if (dual || prep_in)
    bgp_cfg_add ("bgp peer local-as %U %u%s%s", format_bgp_addr, addr, las,
		 dual ? " dual-as" : "", prep_in ? " prepend-inbound" : "");
  if (mrai != ~0)
    bgp_cfg_add ("bgp peer mrai %U %u", format_bgp_addr, addr, mrai);
  if (addpath)
    bgp_cfg_add ("bgp peer add-path %U l2vpn-evpn %s", format_bgp_addr, addr,
		 addpath);
  if (addpath4)
    bgp_cfg_add ("bgp peer add-path %U ipv4-unicast %s", format_bgp_addr,
		 addr, addpath4);
  if (addpath6)
    bgp_cfg_add ("bgp peer add-path %U ipv6-unicast %s", format_bgp_addr,
		 addr, addpath6);
  if (v6)
    bgp_cfg_add ("bgp peer ipv6-unicast %U on", format_bgp_addr, addr);
  if (enh)
    bgp_cfg_add ("bgp peer extended-nexthop %U on", format_bgp_addr, addr);
  if (dflt4)
    bgp_cfg_add ("bgp peer default-originate %U ipv4-unicast", format_bgp_addr,
		 addr);
  if (dflt6)
    bgp_cfg_add ("bgp peer default-originate %U ipv6-unicast", format_bgp_addr,
		 addr);
  if (gtsm)
    bgp_cfg_add ("bgp peer ttl-security %U hops %u", format_bgp_addr, addr,
		 gtsm);
  if (password)
    bgp_cfg_add ("bgp peer password %U %v", format_bgp_addr, addr, password);
  vec_foreach (aop, aos)
    {
      bgp_cfg_add ("bgp peer tcp-ao %U%v", format_bgp_addr, addr, *aop);
      vec_free (*aop);
    }
  vec_free (aos);
  vec_free (password);
  if (soft)
    bgp_cfg_add ("bgp peer soft-reconfiguration %U inbound", format_bgp_addr,
		 addr);
  if (maxr != ~0)
    bgp_cfg_add ("bgp peer max-routes %U %u%s", format_bgp_addr, addr, maxr,
		 warn ? " warning-only" : "");
  if (rcon || rsta)
    bgp_cfg_add ("bgp peer redistribute %U%s%s", format_bgp_addr, addr,
		 rcon ? " connected" : "", rsta ? " static" : "");
  if (rrc)
    bgp_cfg_add ("bgp peer route-reflector-client %U on", format_bgp_addr,
		 addr);
  if (rpa)
    bgp_cfg_add ("bgp peer remove-private-as %U %s", format_bgp_addr, addr,
		 rpa == 2 ? "all" : "on");
  if (gr_off)
    bgp_cfg_add ("bgp peer graceful-restart %U off", format_bgp_addr, addr);
  if (gr_rt != ~0)
    bgp_cfg_add ("bgp peer graceful-restart %U restart-time %u",
		 format_bgp_addr, addr, gr_rt);
  if (gr_st != ~0)
    bgp_cfg_add ("bgp peer graceful-restart %U stale-time %u",
		 format_bgp_addr, addr, gr_st);
  if (bfd)
    bgp_cfg_add ("bgp peer bfd %U on%s%U%s%U", format_bgp_addr, addr,
		 bfd_int ? " interval " : "", format_bgp_cfg_u32, bfd_int,
		 bfd_mult ? " multiplier " : "", format_bgp_cfg_u32, bfd_mult);
  if (maxr4 != ~0)
    bgp_cfg_add ("bgp peer max-routes %U %u%s ipv4-unicast", format_bgp_addr,
		 addr, maxr4, warn4 ? " warning-only" : "");
  if (maxr6 != ~0)
    bgp_cfg_add ("bgp peer max-routes %U %u%s ipv6-unicast", format_bgp_addr,
		 addr, maxr6, warn6 ? " warning-only" : "");
  if (!disabled)
    vec_add1 (*connect, format (0, "bgp peer connect %U", format_bgp_addr,
				addr));
  return 0;

bad: /* what was parsed so far */
  vec_free (intf);
  vec_free (usrc);
  vec_free (name);
  vec_free (password);
  vec_foreach (aop, aos)
    vec_free (*aop);
  vec_free (aos);
  for (int i = 0; i < 2 * 2 * BGP_CFG_N_FILTERS; i++)
    vec_free (filters[i / (2 * BGP_CFG_N_FILTERS)][i / BGP_CFG_N_FILTERS % 2]
		     [i % BGP_CFG_N_FILTERS]);
  return err;
}

/* peer-group <name> { ... }: the lines of a peer with an address that no peer
 * has, made into those of the group. "bgp enable" waits for them: dynamic
 * neighbors must not come before the group's filters and password. */
static clib_error_t *
bgp_cfg_peer_group (u8 *name, unformat_input_t *in, u8 ***connect)
{
  static const char add[] = "bgp peer add remote", peer[] = "bgp peer ";
  bgp_main_t *bm = bgp_get_main ();
  ip46_address_t none = {}, *members = 0, *m;
  u8 **ranges = 0, **unused = 0, **r, *addr;
  u32 first = vec_len (bm->startup_lines);
  clib_error_t *err;

  none.ip4.as_u32 = ~0;
  addr = format (0, " %U", format_bgp_addr, &none);
  err = bgp_cfg_peer (&none, in, &unused, &members, &ranges);
  if (err)
    {
      clib_error_t *e = clib_error_return (0, "in bgp peer-group %v: %U", name,
					   format_clib_error, err);
      clib_error_free (err);
      err = e;
    }
  for (u32 i = first; !err && i < vec_len (bm->startup_lines); i++)
    {
      u8 *l = bm->startup_lines[i], *g = format (0, "bgp peer-group %v", name);
      u32 n = vec_len (l), at = 0, end;

      while (memcmp (l + at, addr, vec_len (addr)))
	at++; /* every line has the address */
      end = at + vec_len (addr);
      if (at == sizeof (add) - 1 && !memcmp (l, add, at))
	g = format (g, "%.*s", n - end, l + end);
      else
	g = format (g, " config %.*s%.*s", at - (sizeof (peer) - 1),
		    l + sizeof (peer) - 1, n - end, l + end);
      vec_free (l);
      bm->startup_lines[i] = g;
      bm->startup_gate = clib_bitmap_set (bm->startup_gate, i, 1);
    }
  vec_foreach (m, members)
    if (!err)
      {
	bgp_cfg_add ("bgp peer-group %v member %U", name, format_bgp_addr, m);
	vec_add1 (*connect, format (0, "bgp peer connect %U", format_bgp_addr, m));
      }
  vec_foreach (r, ranges)
    {
      if (!err)
	{
	  /* <prefix> [limit <n>] */
	  u32 n = vec_search (*r, ' ');
	  n = n == ~0 ? vec_len (*r) : n;
	  bgp_cfg_add ("bgp listen range %.*s peer-group %v%.*s", n, *r, name,
		       vec_len (*r) - n, *r + n);
	}
      vec_free (*r);
    }
  vec_foreach (r, unused)
    vec_free (*r);
  vec_free (unused);
  vec_free (ranges);
  vec_free (members);
  vec_free (addr);
  return err;
}

static clib_error_t *
bgp_config_fn (vlib_main_t *vm, unformat_input_t *input)
{
  bgp_main_t *bm = bgp_get_main ();
  unformat_input_t sub;
  clib_error_t *err = 0;
  ip4_address_t addr;
  u32 memsize = 0, maxpaths = 0;
  ip4_address_t cluster;
  u8 have_cluster = 0;
  u32 confed_id = 0, *confed_peers = 0, *cp;
  u8 mp_relax = 0;
  u32 v, las = 0;
  u8 enable = 0, have_rid = 0;
  u8 **evpn_es = 0, **connect = 0, **p;
  u8 *limits = 0, *announces = 0, *name = 0, *dupmac = 0;
  struct
  {
    bgp_policy_kind_t kind;
    char *what;
    u8 *name;
    unformat_input_t in;
  } *lists = 0, list;
  unformat_input_t ipv4 = {}, ipv6 = {}, rpki = {}, bmp = {};
  u8 have4 = 0, have6 = 0, have_rpki = 0, have_bmp = 0, rfc8212 = 2;
  ip4_address_t nh;
  u32 len;

  bm->startup_retry_timeout = 60;

  /* First pass collects; lines are emitted below in dependency order. */
  ip4_address_t rid = { 0 };
  ip46_address_t paddr, *peer_addrs = 0;
  unformat_input_t *peers = 0, *evpns = 0, *groups = 0;
  u8 **group_names = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "local-as %u", &las))
	;
      else if (unformat (input, "router-id %U", unformat_ip4_address, &rid))
	have_rid = 1;
      else if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "memory-size %u", &v))
	memsize = v;
      else if (unformat (input, "cluster-id %U", unformat_ip4_address,
			 &cluster))
	have_cluster = 1;
      else if (unformat (input, "confederation-identifier %u", &confed_id))
	;
      else if (unformat (input, "confederation-peer %u", &v))
	vec_add1 (confed_peers, v);
      else if (unformat (input, "ipv4-maximum-paths %u relax", &v))
	maxpaths = v, mp_relax = 1;
      else if (unformat (input, "ipv4-maximum-paths %u", &v))
	maxpaths = v;
      else if (unformat (input, "startup-retry-timeout %u", &v))
	bm->startup_retry_timeout = v;
      else if (unformat (input, "dup-mac-detection %U",
			 unformat_vlib_cli_sub_input, &sub))
	{
	  dupmac = format (dupmac, "");
	  while (unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	    {
	      if (unformat (&sub, "max-moves %u", &v))
		dupmac = format (dupmac, " max-moves %u", v);
	      else if (unformat (&sub, "time %u", &v))
		dupmac = format (dupmac, " time %u", v);
	      else if (unformat (&sub, "disable"))
		dupmac = format (dupmac, " disable");
	      else
		{
		  err = clib_error_return (0,
					   "bgp dup-mac-detection: unknown '%U'",
					   format_unformat_error, &sub);
		  unformat_free (&sub);
		  goto done;
		}
	    }
	  unformat_free (&sub);
	}
      else if (unformat (input, "limits %U", unformat_vlib_cli_sub_input, &sub))
	{
	  while (unformat_check_input (&sub) != UNFORMAT_END_OF_INPUT)
	    {
	      if (unformat (&sub, "max-routes-per-bd %u", &v))
		limits = format (limits, " max-routes-per-bd %u", v);
	      else if (unformat (&sub, "max-routes %u", &v))
		limits = format (limits, " max-routes %u", v);
	      else if (unformat (&sub, "max-tunnels %u", &v))
		limits = format (limits, " max-tunnels %u", v);
	      else if (unformat (&sub, "min-free-memory %u", &v))
		limits = format (limits, " min-free-memory %u", v);
	      else if (unformat (&sub, "max-ipv4-routes %u", &v))
		limits = format (limits, " max-ipv4-routes %u", v);
	      else if (unformat (&sub, "max-ipv6-routes %u", &v))
		limits = format (limits, " max-ipv6-routes %u", v);
	      else
		{
		  err = clib_error_return (0, "bgp limits: unknown '%U'",
					   format_unformat_error, &sub);
		  unformat_free (&sub);
		  goto done;
		}
	    }
	  unformat_free (&sub);
	}
      else if (unformat (input, "evpn %U", unformat_vlib_cli_sub_input, &sub))
	vec_add1 (evpns, sub);
      else if (!have4 && unformat (input, "ipv4-unicast %U",
				   unformat_vlib_cli_sub_input, &ipv4))
	have4 = 1;
      else if (!have6 && unformat (input, "ipv6-unicast %U",
				   unformat_vlib_cli_sub_input, &ipv6))
	have6 = 1;
      else if (!have_rpki &&
	       unformat (input, "rpki %U", unformat_vlib_cli_sub_input, &rpki))
	have_rpki = 1;
      else if (!have_bmp &&
	       unformat (input, "bmp %U", unformat_vlib_cli_sub_input, &bmp))
	have_bmp = 1;
      else if (unformat (input, "ebgp-requires-policy on"))
	rfc8212 = 1;
      else if (unformat (input, "ebgp-requires-policy off"))
	rfc8212 = 0;
      else if ((unformat (input, "prefix-list %v", &name) &&
		(list.kind = BGP_POLICY_PREFIX_LIST, list.what = "prefix-list")) ||
	       (unformat (input, "community-list %v", &name) &&
		(list.kind = BGP_POLICY_COMMUNITY_LIST,
		 list.what = "community-list")) ||
	       (unformat (input, "as-path-list %v", &name) &&
		(list.kind = BGP_POLICY_AS_PATH_LIST,
		 list.what = "as-path-list")) ||
	       (unformat (input, "route-policy %v", &name) &&
		(list.kind = BGP_POLICY_ROUTE_POLICY,
		 list.what = "route-policy")))
	{
	  if (!unformat (input, "%U", unformat_vlib_cli_sub_input, &list.in))
	    {
	      err = clib_error_return (0, "bgp %s %v: '{ seq ... }' required",
				       list.what, name);
	      goto done;
	    }
	  list.name = name;
	  name = 0;
	  vec_add1 (lists, list);
	}
      else if (unformat (input, "announce %U/%u", unformat_ip4_address, &addr, &len))
	{
	  if (len > 32)
	    {
	      err = clib_error_return (0, "bgp announce: bad prefix length %u", len);
	      goto done;
	    }
	  /* One string per line, NUL terminated */
	  announces = format (announces, "bgp announce %U/%u", format_ip4_address,
			      &addr, len);
	  while (1)
	    if (unformat (input, "next-hop %U", unformat_ip4_address, &nh))
	      announces = format (announces, " next-hop %U", format_ip4_address, &nh);
	    else if (unformat (input, "table %u", &v))
	      announces = format (announces, " table %u", v);
	    else
	      break;
	  vec_add1 (announces, 0);
	}
      else if (unformat (input, "peer-group %v %U", &name,
			 unformat_vlib_cli_sub_input, &sub))
	{
	  vec_add1 (groups, sub);
	  vec_add1 (group_names, name);
	  name = 0;
	}
      else if (unformat (input, "peer %U %U", unformat_bgp_addr, &paddr,
			 unformat_vlib_cli_sub_input, &sub))
	{
	  vec_add1 (peers, sub);
	  vec_add1 (peer_addrs, paddr);
	}
      else
	{
	  err = clib_error_return (0, "bgp: unknown '%U'", format_unformat_error,
				   input);
	  goto done;
	}
    }

  if (memsize)
    bgp_cfg_add ("bgp memory-size %u", memsize);
  if (have_cluster)
    bgp_cfg_add ("bgp cluster-id %U", format_ip4_address, &cluster);
  if (confed_id)
    bgp_cfg_add ("bgp confederation identifier %u", confed_id);
  vec_foreach (cp, confed_peers)
    bgp_cfg_add ("bgp confederation peers %u", *cp);
  vec_free (confed_peers);
  if (maxpaths)
    bgp_cfg_add ("bgp ipv4-unicast maximum-paths %u%s", maxpaths,
		 mp_relax ? " relax" : "");
  if (limits)
    bgp_cfg_add ("bgp l2vpn evpn limits%v", limits);
  if (dupmac)
    bgp_cfg_add ("bgp l2vpn evpn dup-mac-detection%v", dupmac);
  if (las)
    bgp_cfg_add ("bgp local-as %u", las);
  if (have_rid)
    bgp_cfg_add ("bgp router-id %U", format_ip4_address, &rid);

  if (rfc8212 != 2)
    {
      bgp_cfg_add ("bgp ebgp-requires-policy %s", rfc8212 ? "on" : "off");
      bgp_cfg_gate ();
    }
  for (int i = 0; i < vec_len (lists); i++)
    if ((err = bgp_cfg_policy (lists[i].kind, lists[i].what, lists[i].name,
			       &lists[i].in)))
      goto done;
  if (have_rpki && (err = bgp_cfg_rpki (&rpki)))
    goto done;
  if (have_bmp && (err = bgp_cfg_bmp (&bmp)))
    goto done;
  if (have4 && (err = bgp_cfg_ipv4 (&ipv4)))
    goto done;
  if (have6 && (err = bgp_cfg_ipv6 (&ipv6)))
    goto done;
  for (int i = 0; i < vec_len (announces); i += strlen ((char *) announces + i) + 1)
    bgp_cfg_add ("%s", announces + i);

  for (int i = 0; i < vec_len (evpns); i++)
    if ((err = bgp_cfg_evpn (&evpns[i], &evpn_es)))
      goto done;
  vec_foreach (p, evpn_es)
    {
      bgp_cfg_add ("%v", *p);
      vec_free (*p);
    }

  for (int i = 0; i < vec_len (groups); i++)
    if ((err = bgp_cfg_peer_group (group_names[i], &groups[i], &connect)))
      goto done;
  for (int i = 0; i < vec_len (peers); i++)
    {
      if ((err = bgp_cfg_peer (&peer_addrs[i], &peers[i], &connect, 0, 0)))
	goto done;
    }

  if (enable)
    {
      bgp_cfg_add ("bgp enable");
      vec_foreach (p, connect)
	bgp_cfg_add ("%v", *p);
    }
  else if (vec_len (connect))
    vlib_log_notice (bm->log_class, "startup config: peers configured but "
				    "'enable' not set; BGP stays disabled");

done:
  for (int i = 0; i < vec_len (lists); i++)
    {
      unformat_free (&lists[i].in);
      vec_free (lists[i].name);
    }
  vec_free (lists);
  vec_free (name);
  vec_free (announces);
  unformat_free (&ipv4);
  unformat_free (&ipv6);
  unformat_free (&rpki);
  unformat_free (&bmp);
  for (int i = 0; i < vec_len (peers); i++)
    unformat_free (&peers[i]);
  for (int i = 0; i < vec_len (evpns); i++)
    unformat_free (&evpns[i]);
  for (int i = 0; i < vec_len (groups); i++)
    {
      unformat_free (&groups[i]);
      vec_free (group_names[i]);
    }
  vec_free (groups);
  vec_free (group_names);
  vec_free (peers);
  vec_free (evpns);
  vec_free (peer_addrs);
  vec_foreach (p, connect)
    vec_free (*p);
  vec_free (connect);
  vec_free (evpn_es);
  vec_free (limits);
  vec_free (dupmac);
  vec_free (confed_peers); /* on an error before it was used */
  return err;
}

VLIB_CONFIG_FUNCTION (bgp_config_fn, "bgp");

/* ---- apply after the main loop starts --------------------------------------- */

void
bgp_cli_capture (uword arg, u8 *buffer, uword n)
{
  u8 **out = (u8 **) arg;
  vec_add (*out, buffer, n);
}

static uword
bgp_startup_config_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			    vlib_frame_t *f)
{
  bgp_main_t *bm = bgp_get_main ();
  f64 deadline;
  u32 pending = vec_len (bm->startup_lines);

  if (!pending)
    return 0;

  /* Let the rest of startup (interfaces, startup-config scripts) run. */
  vlib_process_suspend (vm, 1.0);
  deadline = vlib_time_now (vm) + bm->startup_retry_timeout;

  while (pending)
    {
      u8 waiting = 0; /* a line that "bgp enable" waits for is not applied */
      for (int i = 0; i < vec_len (bm->startup_lines); i++)
	{
	  u8 **st = &bm->startup_status[i];
	  if (!strncmp ((char *) *st, "applied", 7))
	    continue;

	  if (waiting && vec_len (bm->startup_lines[i]) == 10 &&
	      !memcmp (bm->startup_lines[i], "bgp enable", 10))
	    {
	      vec_reset_length (*st);
	      *st = format (*st, "pending: waiting for the lists and "
				 "route-policies");
	      continue;
	    }

	  unformat_input_t in;
	  u8 *out = 0;
	  unformat_init_string (&in, (char *) bm->startup_lines[i],
				vec_len (bm->startup_lines[i]));
	  int rv = vlib_cli_input (vm, &in, bgp_cli_capture, (uword) &out);
	  unformat_free (&in);

	  vec_reset_length (*st);
	  if (rv == 0)
	    {
	      *st = format (*st, "applied");
	      pending--;
	      vlib_log_info (bm->log_class, "startup config: %U", format_bgp_cfg_line,
			     bm->startup_lines[i]);
	    }
	  else
	    {
	      *st = format (*st, "pending: %v", out);
	      waiting |= clib_bitmap_get (bm->startup_gate, i);
	    }
	  vec_free (out);
	}

      if (!pending)
	break;
      if (vlib_time_now (vm) >= deadline)
	{
	  for (int i = 0; i < vec_len (bm->startup_lines); i++)
	    if (strncmp ((char *) bm->startup_status[i], "applied", 7))
	      {
		vlib_log_err (bm->log_class,
			      "startup config: gave up on '%U' after %.0fs: %v",
			      format_bgp_cfg_line, bm->startup_lines[i],
			      bm->startup_retry_timeout,
			      bm->startup_status[i]);
		/* "pending: ..." becomes "failed: ..." */
		u8 *s = format (0, "failed");
		vec_add (s, bm->startup_status[i] + 7,
			 vec_len (bm->startup_status[i]) - 7);
		vec_free (bm->startup_status[i]);
		bm->startup_status[i] = s;
	      }
	  break;
	}
      vlib_process_suspend (vm, 1.0);
    }

  return 0;
}

VLIB_REGISTER_NODE (bgp_startup_config_node) = {
  .function = bgp_startup_config_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bgp-startup-config",
  .process_log2_n_stack_bytes = 18, /* runs CLI commands (tunnels, BDs) */
};

BGP_CLI (bgp_show_startup_config_command, "show bgp startup-config",
	 "show bgp startup-config")
{
  bgp_main_t *bm = bgp_get_main ();

  if (!vec_len (bm->startup_lines))
    {
      vlib_cli_output (vm, "No bgp { } section in the startup configuration");
      return 0;
    }
  vlib_cli_output (vm, "BGP Startup Configuration");
  for (int i = 0; i < vec_len (bm->startup_lines); i++)
    {
      /* "applied", or "pending: <why>", "failed: <why>" */
      u8 *st = bm->startup_status[i], *state = 0, *why = 0;
      u32 n = vec_search (st, ':');

      vec_add (state, st, n == ~0 ? vec_len (st) : n);
      if (n != ~0 && vec_len (st) > n + 2)
	vec_add (why, st + n + 2, vec_len (st) - n - 2);
      while (vec_len (why) && why[vec_len (why) - 1] <= ' ')
	vec_dec_len (why, 1);
      vlib_cli_output (vm, "  %-8v %U", state, format_bgp_cfg_line, bm->startup_lines[i]);
      if (vec_len (why))
	vlib_cli_output (vm, "             %v", why);
      vec_free (state);
      vec_free (why);
    }
  return 0;
}
