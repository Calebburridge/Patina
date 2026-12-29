"""Starting configs. Every address, name, key and hash here is invented."""

from __future__ import annotations

import textwrap


def _t(text: str) -> str:
    return textwrap.dedent(text).strip("\n") + "\n"


def ios(n: int, host: str, ports: int, legacy: bool) -> str:
    intf = "".join(
        f"interface GigabitEthernet0/{i}\n description {'Uplink to core' if i == 1 else f'Access port {i}'}\n"
        + (" switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk allowed vlan 10,20,30\n" if i == 1 else
           f" switchport mode access\n switchport access vlan {10 if i % 3 else 20}\n switchport voice vlan 30\n spanning-tree portfast\n")
        for i in range(1, ports + 1))  # fmt: skip
    return _t(f"""\
version {'12.2' if legacy else '15.2'}
no service pad
service timestamps debug datetime msec
service timestamps log datetime msec
{'no service password-encryption' if n % 5 == 0 else 'service password-encryption'}
hostname {host}
logging buffered 16384
enable secret 9 $9$SimEnable{n:04d}$9wq2f0aZkQ
username netops privilege 15 secret 9 $9$SimUser{n:04d}$kk0QpLm3
aaa new-model
aaa authentication login default group tacacs+ local
clock timezone MST -7 0
ip domain-name sim.example
spanning-tree mode rapid-pvst
vlan 10
 name USERS
vlan 20
 name PRINTERS
vlan 30
 name VOICE
vlan 999
 name NATIVE
""") + intf + _t(f"""\
interface Vlan10
 description Management
 ip address 10.{n // 250}.{n % 250}.2 255.255.255.0
ip default-gateway 10.{n // 250}.{n % 250}.1
{'ip http server' if n % 4 == 0 else 'no ip http server'}
ip http secure-server
ip access-list standard MGMT
 permit 10.0.0.0 0.255.255.255
 deny any log
logging host 10.250.0.10
snmp-server community {'public' if n % 6 == 0 else f'S1mRead{n:04d}'} RO
snmp-server location Closet {n}
snmp-server contact netops@sim.example
tacacs server ISE1
 address ipv4 10.250.0.20
 key 7 0{n % 9}1C2E3A5D{n:04d}
banner motd ^C
Authorized use only. Activity is recorded.
^C
line con 0
 logging synchronous
line vty 0 4
 access-class MGMT in
 exec-timeout 15 0
 transport input {'telnet ssh' if legacy else 'ssh'}
line vty 5 15
 transport input {'telnet ssh' if legacy else 'ssh'}
ntp server 10.250.0.1
ntp server 10.250.0.2
""")  # fmt: skip


def iosxe(n: int, host: str, ports: int) -> str:
    base = ios(n, host, ports, False).replace("version 15.2", "version 17.12").replace("GigabitEthernet0/", "GigabitEthernet1/0/")
    # Kept out of the "archive" section on every fourth device, so the UI has a case with no safety net.
    if n % 4 != 3:
        base = base.replace("spanning-tree mode", "archive\n path flash:patina-archive\n maximum 5\nspanning-tree mode", 1)
    return base.replace("ip http secure-server\n", _cert(n) + "ip http secure-server\n", 1)


def _cert(n: int) -> str:
    return (f"crypto pki trustpoint TP-self-signed-{n}\n enrollment selfsigned\n revocation-check none\n"
            f"crypto pki certificate chain TP-self-signed-{n}\n certificate self-signed 01\n"
            f"  30820330 30820218 A0030201 02020101 300D0609 2A864886 F70D0101 0{n:07d}\n"
            "  05003031 312F302D 06035504 03132649 4F532D53 656C662D 5369676E 65642D43\n  \tquit\n")  # fmt: skip


def wlc(n: int, host: str) -> str:
    base = iosxe(n if n % 4 != 3 else n + 1, host, 4)
    return base.replace("banner motd", _t(f"""\
wireless management interface Vlan10
wireless profile policy CORP-POLICY
 description Corporate users
 vlan USERS
 session-timeout 28800
 no shutdown
wireless profile policy GUEST-POLICY
 description Guest users
 vlan GUEST
 session-timeout 14400
 no shutdown
wireless tag policy CAMPUS
 wlan CORP policy CORP-POLICY
 wlan GUEST policy GUEST-POLICY
wlan CORP 1 CORP
 radio policy dot11 5ghz
 security dot1x authentication-list default
 no shutdown
wlan GUEST 2 GUEST
 no security wpa akm dot1x
 security wpa psk set-key ascii 0 SimGuest{n:04d}Pass
 security wpa akm psk
 no shutdown
ap country US
""") + "banner motd", 1)  # fmt: skip


def nxos(n: int, host: str, ports: int) -> str:
    intf = "".join(
        f"interface Ethernet1/{i}\n  description Server port {i}\n  switchport access vlan {110 if i % 2 else 120}\n"
        "  spanning-tree port type edge\n  mtu 9216\n" for i in range(1, ports + 1))  # fmt: skip
    return _t(f"""\
version 10.3(4a) Bios:version 05.47
hostname {host}
vdc {host} id 1
  limit-resource vlan minimum 16 maximum 4094
feature tacacs+
feature interface-vlan
feature lacp
feature vpc
username admin password 5 $5$SimNx{n:04d}$Kq0oP2n role network-admin
ip domain-lookup
snmp-server user admin network-admin auth md5 0x51{n:06d}ab priv 0x51{n:06d}ab localizedkey
snmp-server community SimNxRo{n:04d} group network-operator
ntp server 10.250.0.1 use-vrf management
vlan 1,110,120
vlan 110
  name APP
vlan 120
  name DB
vrf context management
  ip route 0.0.0.0/0 10.{n // 250}.{n % 250}.1
""") + intf + _t(f"""\
interface mgmt0
  vrf member management
  ip address 10.{n // 250}.{n % 250}.2/24
line console
line vty
logging server 10.250.0.10 6 use-vrf management
""")  # fmt: skip


def asa(n: int, host: str) -> str:
    return _t(f"""\
hostname {host}
domain-name sim.example
enable password $sha512$5000$SimAsa{n:04d}$Qw9 pbkdf2
names
interface GigabitEthernet0/0
 description Outside
 nameif outside
 security-level 0
 ip address 203.0.113.{n % 200 + 2} 255.255.255.0
interface GigabitEthernet0/1
 description Inside
 nameif inside
 security-level 100
 ip address 10.{n // 250}.{n % 250}.1 255.255.255.0
interface GigabitEthernet0/2
 shutdown
 no nameif
 no security-level
 no ip address
interface Management0/0
 management-only
 nameif mgmt
 security-level 100
 ip address 10.249.{n % 250}.2 255.255.255.0
object network INSIDE-NET
 subnet 10.{n // 250}.{n % 250}.0 255.255.255.0
object-group network ADMINS
 network-object 10.250.0.0 255.255.255.0
access-list OUTSIDE_IN remark Public services
access-list OUTSIDE_IN extended permit tcp any host 10.{n // 250}.{n % 250}.80 eq https
access-list OUTSIDE_IN extended permit icmp any any echo-reply
access-list OUTSIDE_IN extended deny ip any any log
pager lines 24
logging enable
logging trap informational
logging host inside 10.250.0.10
mtu outside 1500
mtu inside 1500
access-group OUTSIDE_IN in interface outside
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
aaa-server ISE protocol tacacs+
aaa-server ISE (inside) host 10.250.0.20
 key SimAsaTac{n:04d}
snmp-server community SimAsaRo{n:04d}
ssh 10.250.0.0 255.255.255.0 inside
ssh timeout 15
console timeout 15
ntp server 10.250.0.1
username netops password $sha512$5000$SimAsaU{n:04d}$Zz1 pbkdf2 privilege 15
tunnel-group 198.51.100.7 type ipsec-l2l
tunnel-group 198.51.100.7 ipsec-attributes
 ikev1 pre-shared-key SimVpnKey{n:04d}
class-map inspection_default
 match default-inspection-traffic
policy-map global_policy
 class inspection_default
  inspect dns
  inspect icmp
service-policy global_policy global
""")  # fmt: skip


def junos(n: int, host: str, ports: int) -> str:
    intf = "".join(f"""\
    ge-0/0/{i} {{
        description "Access port {i}";
        unit 0 {{
            family ethernet-switching {{
                interface-mode access;
                vlan {{
                    members USERS;
                }}
            }}
        }}
    }}
""" for i in range(ports))  # fmt: skip
    return f"""\
version 23.4R2-S3.9;
system {{
    host-name {host};
    root-authentication {{
        encrypted-password "$6$SimRoot{n:04d}$hZ7s"; ## SECRET-DATA
    }}
    login {{
        user netops {{
            uid 2001;
            class super-user;
            authentication {{
                encrypted-password "$6$SimJun{n:04d}$bQ1x"; ## SECRET-DATA
            }}
        }}
        message "Authorized use only";
    }}
    services {{
        ssh {{
            protocol-version v2;
        }}
{'        telnet;' if n % 5 == 0 else '        netconf;'}
    }}
    time-zone America/Denver;
    syslog {{
        host 10.250.0.10 {{
            any notice;
        }}
    }}
    ntp {{
        server 10.250.0.1;
        server 10.250.0.2;
    }}
}}
interfaces {{
{intf}    irb {{
        unit 10 {{
            family inet {{
                address 10.{n // 250}.{n % 250}.2/24;
            }}
        }}
    }}
}}
snmp {{
    location "Closet {n}";
    community {'public' if n % 6 == 0 else f'SimJunRo{n:04d}'} {{
        authorization read-only;
    }}
}}
routing-options {{
    static {{
        route 0.0.0.0/0 next-hop 10.{n // 250}.{n % 250}.1;
    }}
}}
protocols {{
    lldp {{
        interface all;
    }}
    rstp {{
        bridge-priority 32k;
    }}
}}
firewall {{
    family inet {{
        filter PROTECT-RE {{
            term allow-mgmt {{
                from {{
                    source-address 10.250.0.0/24;
                }}
                then accept;
            }}
        }}
    }}
}}
vlans {{
    USERS {{
        vlan-id 10;
        l3-interface irb.10;
    }}
    VOICE {{
        vlan-id 30;
    }}
}}
"""


def aoscx(n: int, host: str, ports: int) -> str:
    intf = "".join(f"interface 1/1/{i}\n    no shutdown\n    description Access port {i}\n    no routing\n    vlan access 10\n"
                   for i in range(1, ports + 1))  # fmt: skip
    return _t(f"""\
hostname {host}
user admin group administrators password ciphertext AQBapSim{n:04d}Yg0AAACx
banner motd !
Authorized use only.
!
ntp server 10.250.0.1
ntp enable
snmp-server vrf mgmt
snmp-server system-location Closet {n}
snmp-server community SimCxRo{n:04d}
logging 10.250.0.10 severity info vrf mgmt
ssh server vrf mgmt
vlan 1
vlan 10
    name USERS
vlan 30
    name VOICE
    voice
interface mgmt
    no shutdown
    ip static 10.249.{n % 250}.2/24
    default-gateway 10.249.{n % 250}.1
""") + intf + _t(f"""\
interface vlan 10
    description Management
    ip address 10.{n // 250}.{n % 250}.2/24
ip route 0.0.0.0/0 10.{n // 250}.{n % 250}.1
{'https-server vrf default' if n % 3 == 0 else 'https-server vrf mgmt'}
""")  # fmt: skip


def aoss(n: int, host: str) -> str:
    return _t(f"""\
hostname "{host}"
module 1 type j9727a
include-credentials
password manager user-name "admin" sha1 "da39a3ee5e6b4b0d3255bfef95601890{n:08d}"
timesync ntp
ntp unicast
ntp server 10.250.0.1 iburst
ntp enable
time timezone -420
{'no telnet-server' if n % 3 else 'telnet-server'}
web-management ssl
ip default-gateway 10.{n // 250}.{n % 250}.1
logging 10.250.0.10
interface 1
   name "Uplink"
interface 2
   name "Printer"
snmp-server community "{'public' if n % 4 == 0 else f'SimSwRo{n:04d}'}" operator
snmp-server contact "netops" location "Closet {n}"
vlan 1
   name "DEFAULT_VLAN"
   no untagged 1-20
   untagged 21-28
   no ip address
vlan 10
   name "USERS"
   untagged 1-20
   tagged 24
   ip address 10.{n // 250}.{n % 250}.2 255.255.255.0
vlan 30
   name "VOICE"
   tagged 1-20,24
   voice
""")  # fmt: skip


def comware(n: int, host: str, ports: int) -> str:
    intf = "".join(f"interface GigabitEthernet1/0/{i}\n port link-mode bridge\n description Access port {i}\n port access vlan 10\n"
                   for i in range(1, ports + 1))  # fmt: skip
    return _t(f"""\
sysname {host}
clock timezone MST minus 07:00:00
irf mac-address persistent timer
lldp global enable
vlan 1
vlan 10
 name USERS
vlan 30
 name VOICE
stp global enable
interface NULL0
interface Vlan-interface10
 description Management
 ip address 10.{n // 250}.{n % 250}.2 255.255.255.0
""") + intf + _t(f"""\
line vty 0 63
 authentication-mode scheme
 user-role network-operator
 idle-timeout 15 0
ip route-static 0.0.0.0 0 10.{n // 250}.{n % 250}.1
info-center loghost 10.250.0.10
snmp-agent
snmp-agent community read cipher $c$3$SimCw{n:04d}wPq0
snmp-agent sys-info location Closet {n}
snmp-agent sys-info version v2c v3
{'telnet server enable' if n % 3 == 0 else 'undo telnet server enable'}
ssh server enable
ntp-service enable
ntp-service unicast-server 10.250.0.1
local-user netops class manage
 password hash $h$6$SimCwU{n:04d}$t0Zx==
 service-type ssh
 authorization-attribute user-role network-admin
""")  # fmt: skip


def os10(n: int, host: str, ports: int) -> str:
    intf = "".join(f"interface ethernet1/1/{i}\n description Server port {i}\n no shutdown\n switchport access vlan 10\n flowcontrol receive on\n"
                   for i in range(1, ports + 1)).replace(" flowcontrol receive on\n", "")  # fmt: skip
    return _t(f"""\
ip vrf default
interface breakout 1/1/25 map 100g-1x
iscsi target port 860
hostname {host}
system-user linuxadmin password $6$SimOs10{n:04d}$iQx
username admin password $6$rounds=656000$SimAdm{n:04d}$qP role sysadmin priv-lvl 15
aaa authentication login default local
interface vlan1
 no shutdown
interface vlan10
 description Management
 no shutdown
 ip address 10.{n // 250}.{n % 250}.2/24
interface mgmt1/1/1
 no shutdown
 no ip address dhcp
 ip address 10.249.{n % 250}.2/24
""") + intf + _t(f"""\
ip route 0.0.0.0/0 10.{n // 250}.{n % 250}.1
snmp-server community SimOs10Ro{n:04d} ro
logging server 10.250.0.10
ntp server 10.250.0.1
{'ip telnet server enable' if n % 3 == 0 else 'ip ssh server enable'}
""")  # fmt: skip


def os9(n: int, host: str, ports: int) -> str:
    intf = "".join(f"interface TenGigabitEthernet 0/{i}\n description Server port {i}\n no ip address\n switchport\n no shutdown\n"
                   for i in range(ports))  # fmt: skip
    return _t(f"""\
boot system stack-unit 0 primary system: A:
hostname {host}
protocol lldp
 no disable
enable password 7 b125455cf679b2{n:06d}
username netops password 7 888dc89d1f1bca{n:06d} privilege 15
stack-unit 0 provision S4810
""") + intf + _t(f"""\
interface ManagementEthernet 0/0
 ip address 10.249.{n % 250}.2/24
 no shutdown
interface Vlan 1
interface Vlan 10
 description Management
 ip address 10.{n // 250}.{n % 250}.2/24
 untagged TenGigabitEthernet 0/1-10
 no shutdown
ip route 0.0.0.0/0 10.{n // 250}.{n % 250}.1
snmp-server community SimOs9Ro{n:04d} ro
logging 10.250.0.10
ntp server 10.250.0.1
{'ip telnet server enable' if n % 3 == 0 else 'ip ssh server enable'}
line console 0
line vty 0
 exec-timeout 15 0
line vty 1
 exec-timeout 15 0
""")  # fmt: skip
