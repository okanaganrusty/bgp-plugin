# BGP Active/Passive Connection Mode Feature

## Overview

This feature adds support for configuring BGP peers to operate in either **active** or **passive** connection modes, providing flexibility in how BGP sessions are established.

## Connection Modes

### Active Mode (Default)
- VPP actively initiates TCP connections to the configured peer
- Implements automatic retry logic with configurable retry timer (default: 120 seconds)
- Connection failures trigger retry attempts
- Best for typical BGP peering scenarios

### Passive Mode
- VPP waits for the remote peer to initiate the TCP connection
- No outbound connection attempts are made
- Suitable for scenarios where:
  - Remote peer is behind NAT or firewall
  - Security policies require peers to initiate connections
  - Configuring route reflector clients that connect to the RR

## Implementation Details

### Changes to Data Structures

#### bgp_conn_mode_t Enum (`bgp.h`)
```c
typedef enum
{
  BGP_CONN_MODE_ACTIVE = 0,   /* Actively initiate connection */
  BGP_CONN_MODE_PASSIVE = 1,  /* Wait for peer to connect */
} bgp_conn_mode_t;
```

#### bgp_peer_config_t Structure
Added fields:
- `u8 connection_mode` - Stores the connection mode (active/passive)
- `u16 connect_retry_time` - Retry interval for active connections

#### bgp_session_t Structure
Added fields:
- `u8 connection_mode` - Session-level connection mode
- `u16 connect_retry_time` - Retry timer value
- `f64 connect_retry_timer` - Timestamp for next retry attempt

### Key Functions

#### bgp_session_connect()
Enhanced to check connection mode:
- For **passive mode**: Allocates session, sets state to ACTIVE, and returns without connecting
- For **active mode**: Initiates TCP connection via VPP session layer

#### bgp_session_connect_active()
Wrapper function for explicitly initiating active connections.

#### bgp_session_handle_connect_retry_timer()
New function that handles connection retry logic:
- Only operates in active mode
- Checks if retry timer has expired
- Attempts reconnection to failed peers

#### bgp_app_accept_callback()
Enhanced to:
- Validate incoming connections against configured peers
- Accept connections from both active and passive peers
- Reject connections from unconfigured peers
- Set session parameters from peer configuration

#### format_bgp_conn_mode()
Format function for displaying connection mode in CLI output.

### API Changes

#### bgp.api
Added `connection_mode` parameter to `bgp_peer_add`:
```c
autoreply define bgp_peer_add
{
  // ... existing fields ...
  u8 connection_mode [default=0];  // 0=active, 1=passive
};
```

### CLI Commands

#### bgp peer add
Enhanced to support connection mode:
```
bgp peer add remote <addr> remote-as <asn> [local <addr>]
    [local-as <asn>] [interface <name>] [mode <active|passive>]
```

Examples:
```
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 mode active
vpp# bgp peer add remote 10.0.0.3 remote-as 65003 mode passive
```

#### bgp peer connect
New command to manually initiate connections:
```
bgp peer connect <addr>
```

This command enables the peer and:
- For active mode: Initiates the TCP connection
- For passive mode: Just enables the peer to accept connections

#### show bgp peers
Enhanced to display connection mode:
```
vpp# show bgp peers
BGP Peers:
Remote Address       Remote AS  Local AS   Mode         State
10.0.0.2            65002      65001      Active       Configured
10.0.0.3            65003      65001      Passive      Configured
```

## Usage Examples

### Scenario 1: Standard Active Peering
```
vpp# bgp local-as 65001
vpp# bgp router-id 10.0.0.1
vpp# bgp peer add remote 10.0.0.2 remote-as 65002 mode active
vpp# bgp peer connect 10.0.0.2
```

VPP will actively connect to 10.0.0.2 and retry if the connection fails.

### Scenario 2: Passive Route Reflector Client
```
vpp# bgp local-as 65001
vpp# bgp router-id 10.0.0.1
vpp# bgp peer add remote 10.0.0.2 remote-as 65001 mode passive
```

VPP will wait for 10.0.0.2 to connect. No outbound connection attempts are made.

### Scenario 3: Mixed Environment
```
vpp# bgp local-as 65001
vpp# bgp router-id 10.0.0.1

# Active connection to external peer
vpp# bgp peer add remote 10.1.0.2 remote-as 65002 mode active

# Passive for internal route reflector clients
vpp# bgp peer add remote 10.0.0.10 remote-as 65001 mode passive
vpp# bgp peer add remote 10.0.0.11 remote-as 65001 mode passive
```

## Connection State Machine

### Active Mode Flow
1. Peer configured with `mode active`
2. `bgp peer connect` command issued
3. State: IDLE → CONNECT
4. TCP connection attempted
5. On success: State → OPEN_SENT → OPEN_CONFIRM → ESTABLISHED
6. On failure: State → IDLE, retry timer set
7. When retry timer expires, return to step 3

### Passive Mode Flow
1. Peer configured with `mode passive`
2. State: IDLE → ACTIVE (waiting)
3. Remote peer connects
4. `bgp_app_accept_callback()` validates peer
5. State: ACTIVE → CONNECT → OPEN_SENT → OPEN_CONFIRM → ESTABLISHED

## Retry Logic (Active Mode Only)

- **Default Retry Interval**: 120 seconds (BGP_CONNECT_RETRY_TIME_DEFAULT)
- **Behavior**: After connection failure, the session enters IDLE state with retry timer set
- **Timer Handling**: `bgp_session_handle_connect_retry_timer()` checks and processes retry attempts
- **Configurable**: Stored in `bgp_peer_config_t.connect_retry_time`

## Security Considerations

### Passive Mode Benefits
- Reduces attack surface by not initiating outbound connections
- Allows firewall rules to restrict connection direction
- Useful in DMZ or edge deployment scenarios

### Peer Validation
- Incoming connections are validated against configured peer list
- Unconfigured peers are rejected in `bgp_app_accept_callback()`
- Both active and passive peers can accept incoming connections

## Files Modified

1. **bgp.h** - Added enums, updated structures, added function prototypes
2. **bgp.c** - Enhanced CLI commands, added peer connect command
3. **bgp_session.c** - Implemented connection mode logic, retry handling
4. **bgp_api.c** - Updated API handlers for connection mode
5. **bgp.api** - Added connection_mode parameter to bgp_peer_add
6. **README.md** - Added documentation for connection modes

## Testing Recommendations

### Test Case 1: Active Mode Success
1. Configure two VPP instances with active mode on both
2. Verify both can establish connection
3. Check session reaches ESTABLISHED state

### Test Case 2: Active Mode Retry
1. Configure active peer to unreachable address
2. Verify retry timer behavior
3. Bring up peer and verify eventual connection

### Test Case 3: Passive Mode
1. Configure VPP A in passive mode
2. Configure VPP B in active mode
3. Verify B connects to A successfully
4. Verify A does not initiate connection

### Test Case 4: Mixed Mode
1. Configure active and passive peers on same VPP
2. Verify each behaves according to its mode
3. Check `show bgp peers` displays correct modes

### Test Case 5: Security
1. Attempt connection from unconfigured peer
2. Verify rejection in passive mode
3. Check logs for security events

## Future Enhancements

1. **Configurable Retry Timer**: Add CLI option to set custom retry intervals
2. **Connection Statistics**: Track connection attempts and failures per peer
3. **Dynamic Mode Switching**: Allow runtime mode changes without peer removal
4. **IPv6 Support**: Extend passive mode to IPv6 peers
5. **Authentication**: Add MD5 or TCP-AO support for passive connections
6. **Rate Limiting**: Implement connection rate limiting for passive mode

## References

- RFC 4271 - A Border Gateway Protocol 4 (BGP-4)
  - Section 8: BGP Connection Collision Detection
  - Section 10: BGP Timers (Connect Retry Timer)
- RFC 4760 - Multiprotocol Extensions for BGP-4
- VPP Session Layer Documentation
