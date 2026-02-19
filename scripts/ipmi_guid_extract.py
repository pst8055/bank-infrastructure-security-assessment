import socket, binascii, time

target = "10.0.0.5"
port = 623

def send_recv(data, timeout=15):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(data, (target, port))
    try:
        r, _ = s.recvfrom(4096)
        return r
    finally:
        s.close()

# === ASF Presence Ping ===
asf_ping = bytes([
    0x06, 0x00, 0xff, 0x06,
    0x00, 0x00, 0x11, 0xbe,
    0x80, 0x00, 0x00, 0x00,
])

print("=== ASF Presence Ping ===")
try:
    data = send_recv(asf_ping)
    print(f"Response ({len(data)} bytes): {binascii.hexlify(data).decode()}")
    if len(data) >= 16:
        iana = binascii.hexlify(data[4:8]).decode()
        print(f"IANA Enterprise: {iana}")
        if len(data) > 12:
            entities = data[12]
            print(f"IPMI supported: {'YES' if entities & 0x20 else 'no'}")
except socket.timeout:
    print("No ASF response")

time.sleep(1)

# === Get System GUID via IPMI v1.5 (Auth=None) ===
rs_addr = 0x20
net_fn_lun = 0x18  # App request (0x06 << 2)
hdr_chk = (-(rs_addr + net_fn_lun)) & 0xFF
rq_addr = 0x81
rq_seq = 0x08
cmd = 0x37  # Get System GUID
body_chk = (-(rq_addr + rq_seq + cmd)) & 0xFF

ipmi_msg = bytes([rs_addr, net_fn_lun, hdr_chk, rq_addr, rq_seq, cmd, body_chk])
rmcp = bytes([
    0x06, 0x00, 0xff, 0x07,
    0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    len(ipmi_msg),
]) + ipmi_msg

print(f"\n=== Get System GUID (v1.5, No Auth) ===")
print(f"Sending: {binascii.hexlify(rmcp).decode()}")
try:
    data2 = send_recv(rmcp)
    print(f"Response ({len(data2)} bytes): {binascii.hexlify(data2).decode()}")
    if len(data2) > 20:
        cc = data2[20]
        print(f"Completion code: 0x{cc:02x}")
        if cc == 0x00 and len(data2) >= 37:
            guid = data2[21:37]
            g = guid
            uuid_str = (
                f"{g[3]:02x}{g[2]:02x}{g[1]:02x}{g[0]:02x}-"
                f"{g[5]:02x}{g[4]:02x}-"
                f"{g[7]:02x}{g[6]:02x}-"
                f"{g[8]:02x}{g[9]:02x}-"
                f"{g[10]:02x}{g[11]:02x}{g[12]:02x}{g[13]:02x}{g[14]:02x}{g[15]:02x}"
            )
            print(f"\n*** SYSTEM GUID: {binascii.hexlify(guid).decode()}")
            print(f"*** UUID FORMAT: {uuid_str}")
        elif cc == 0xd4:
            print("Auth required for Get System GUID")
    for i, b in enumerate(data2):
        print(f"  [{i:2d}] 0x{b:02x}")
except socket.timeout:
    print("Timeout - Auth=None may be blocked for this command")

time.sleep(1)

# === Try Get Channel Auth with different channel numbers ===
# to check if auth=none is allowed on any channel
print(f"\n=== Channel Auth scan ===")
for channel in [0x01, 0x0e, 0x00]:
    rs_addr = 0x20
    net_fn_lun = 0x18
    hdr_chk = (-(rs_addr + net_fn_lun)) & 0xFF
    rq_addr = 0x81
    rq_seq = 0x08
    cmd_auth = 0x38  # Get Channel Auth Capabilities
    channel_byte = 0x80 | channel  # bit 7 = IPMI v2.0
    priv = 0x04  # Admin
    body_chk = (-(rq_addr + rq_seq + cmd_auth + channel_byte + priv)) & 0xFF

    ipmi_msg = bytes([rs_addr, net_fn_lun, hdr_chk, rq_addr, rq_seq, cmd_auth, channel_byte, priv, body_chk])
    rmcp = bytes([0x06, 0x00, 0xff, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, len(ipmi_msg)]) + ipmi_msg

    try:
        data3 = send_recv(rmcp, timeout=10)
        cc = data3[20] if len(data3) > 20 else 0xff
        auth_byte = data3[22] if len(data3) > 22 else 0
        print(f"Channel 0x{channel:02x}: CC=0x{cc:02x}, AuthTypes=0x{auth_byte:02x} None={'YES' if auth_byte & 0x01 else 'no'} MD2={'YES' if auth_byte & 0x02 else 'no'} MD5={'YES' if auth_byte & 0x04 else 'no'} Pwd={'YES' if auth_byte & 0x10 else 'no'}")

        # Check if anonymous login is allowed
        if len(data3) > 24:
            ext = data3[24]
            print(f"  Anonymous login: {'YES' if ext & 0x01 else 'no'}, Null user: {'YES' if ext & 0x02 else 'no'}, Non-null user: {'YES' if ext & 0x04 else 'no'}")
    except:
        print(f"Channel 0x{channel:02x}: no response")
