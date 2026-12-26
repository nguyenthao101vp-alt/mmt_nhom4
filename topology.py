
import json
import argparse
from pathlib import Path
from ipaddress import ip_network
from mininet.net import Mininet
from mininet.node import Node,OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel

CONFIG_PATH=Path(__file__).resolve().parent.parent/"config.json"

class LinuxRouter(Node):
    def config(self,**params):
        super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")

    def terminate(self):
        self.cmd("sysctl -w net.ipv4.ip_forward=0")
        super().terminate()

def load_config():
    with open(CONFIG_PATH,encoding="utf-8") as f:
        return json.load(f)

def build_network(config,bandwidth=None):
    n=config["network"]
    t=config["topology"]

    edge_prefix=ip_network(t["edge_subnet"]).prefixlen
    wan_prefix=ip_network(t["wan_subnet"]).prefixlen
    server_prefix=ip_network(t["server_subnet"]).prefixlen

    if bandwidth is None:
        bandwidth=n["default_bandwidth_mbps"]

    net=Mininet(controller=None,switch=OVSSwitch,link=TCLink,build=False)

    try:
        edge=net.addHost("edge",ip=f'{n["edge_ip"]}/{edge_prefix}',defaultRoute=f'via {n["router_edge_ip"]}')
        ipfs=net.addHost("ipfs",ip=f'{n["storage_ip"]}/{server_prefix}',defaultRoute=f'via {n["router_server_ip"]}')
        blockchain=net.addHost("blockchain",ip=f'{n["blockchain_ip"]}/{server_prefix}',defaultRoute=f'via {n["router_server_ip"]}')

        r1=net.addHost("r1",cls=LinuxRouter,ip=None)
        r2=net.addHost("r2",cls=LinuxRouter,ip=None)

        s1=net.addSwitch("s1",failMode="standalone")
        s2=net.addSwitch("s2",failMode="standalone")

        net.addLink(edge,s1)
        net.addLink(s1,r1,intfName2="r1-lan")

        net.addLink(
            r1,r2,
            intfName1="r1-wan",
            intfName2="r2-wan",
            bw=bandwidth,
            delay=f'{n["delay_ms"]}ms',
            loss=n["loss_percent"]
        )

        net.addLink(r2,s2,intfName1="r2-lan")
        net.addLink(s2,ipfs)
        net.addLink(s2,blockchain)

        net.build()
        net.start()

        r1.setIP(n["router_edge_ip"],prefixLen=edge_prefix,intf="r1-lan")
        r1.setIP(t["router1_wan_ip"],prefixLen=wan_prefix,intf="r1-wan")

        r2.setIP(t["router2_wan_ip"],prefixLen=wan_prefix,intf="r2-wan")
        r2.setIP(n["router_server_ip"],prefixLen=server_prefix,intf="r2-lan")

        r1.cmd(f'ip route replace {t["server_subnet"]} via {t["router2_wan_ip"]}')
        r2.cmd(f'ip route replace {t["edge_subnet"]} via {t["router1_wan_ip"]}')

        print(f"\nWAN bandwidth: {bandwidth} Mbps")
        print(f'WAN delay: {n["delay_ms"]} ms')
        print(f'WAN loss: {n["loss_percent"]}%\n')

        return net

    except BaseException:
        net.stop()
        raise

def run_tests(net):
    edge=net.get("edge")
    ipfs=net.get("ipfs")
    blockchain=net.get("blockchain")

    print("\n=== IP ADDRESSES AND ROUTING ===")
    for name in ["edge","r1","r2","ipfs","blockchain"]:
        node=net.get(name)
        print(f"\n--- {name} ---")
        print(node.cmd("ip -4 addr show"))
        print(node.cmd("ip route"))

    print("\n=== EDGE TO IPFS ===")
    print(edge.cmd(f"ping -c 4 {ipfs.IP()}"))

    print("\n=== EDGE TO BLOCKCHAIN ===")
    print(edge.cmd(f"ping -c 4 {blockchain.IP()}"))

    print("\n=== IPFS TO EDGE ===")
    print(ipfs.cmd(f"ping -c 4 {edge.IP()}"))

    print("\n=== TRACEROUTE ===")
    print(edge.cmd(f"traceroute -n {ipfs.IP()}"))

    print("\n=== WAN QUEUE DISCIPLINE ===")
    print(net.get("r1").cmd("tc -s qdisc show dev r1-wan"))
    print(net.get("r2").cmd("tc -s qdisc show dev r2-wan"))
    print("\n=== WAN BANDWIDTH CLASSES ===")
    print(net.get("r1").cmd("tc -s class show dev r1-wan"))
    print(net.get("r2").cmd("tc -s class show dev r2-wan"))
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--bandwidth",type=float)
    parser.add_argument("--test",action="store_true")
    args=parser.parse_args()

    setLogLevel("info")
    config=load_config()
    net=build_network(config,args.bandwidth)

    try:
        if args.test:
            run_tests(net)
        else:
            CLI(net)
    finally:
        net.stop()

if __name__=="__main__":
    main()
