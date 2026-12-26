import argparse
import docker
from ipaddress import ip_network
from mininet.net import Containernet
from mininet.node import OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel
from topology import LinuxRouter,load_config,run_tests
from pathlib import Path
import os
from services import start_ipfs,start_blockchain,test_services

IMAGE="tv2-node:1.0"

CONTAINERS=["mn.edge","mn.ipfs","mn.blockchain"]

def clean_containers(force=False):
    client=docker.from_env()
    for container in client.containers.list(all=True):
        if container.name not in CONTAINERS:
            continue
        if container.status=="running" and not force:
            raise RuntimeError(f"{container.name} is running. Exit the old testbed first.")
        container.remove(force=force)
        print(f"Removed {container.name}")

def check_images(blockchain_enabled):
    client=docker.from_env()
    images=[IMAGE,"tv2-ipfs:1.0"]
    if blockchain_enabled:
        images.append("tv2-blockchain:1.0")
    for image in images:
        try:
            client.images.get(image)
        except docker.errors.ImageNotFound:
            raise RuntimeError(f"Missing image: {image}. See README.md.") from None

def stop_network(net):
    try:
        net.stop()
    finally:
        clean_containers(force=True)

def build_network(config,bandwidth=None,blockchain_enabled=False):
    n=config["network"]
    t=config["topology"]

    edge_prefix=ip_network(t["edge_subnet"]).prefixlen
    wan_prefix=ip_network(t["wan_subnet"]).prefixlen
    server_prefix=ip_network(t["server_subnet"]).prefixlen

    if bandwidth is None:
        bandwidth=n["default_bandwidth_mbps"]

    data=Path(os.environ.get("TV2_DATA_DIR",str(Path.home()/"tv2-data")))
    if "TV2_DATA_DIR" not in os.environ and os.environ.get("SUDO_USER"):
        import pwd
        data=Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir)/"tv2-data"
    data=data.resolve()
    (data/"ipfs").mkdir(parents=True,exist_ok=True)
    video=Path(__file__).resolve().parent.parent/"video"

    net=Containernet(
        controller=None,
        switch=OVSSwitch,
        link=TCLink,
        build=False
    )

    try:
        edge=net.addDocker(
            "edge",
            ip=f'{n["edge_ip"]}/{edge_prefix}',
            defaultRoute=f'via {n["router_edge_ip"]}',
            dimage=IMAGE,
            network_mode="none",
            volumes=[f"{video}:/video:ro"],
            mem_limit="2g",
            cpu_period=100000,
            cpu_quota=200000
            
        )

        ipfs=net.addDocker(
            "ipfs",
            ip=f'{n["storage_ip"]}/{server_prefix}',
            defaultRoute=f'via {n["router_server_ip"]}',
            dimage="tv2-ipfs:1.0",
            volumes=[f"{data}/ipfs:/data/ipfs"],
            network_mode="none",
            mem_limit="1g",
            cpu_period=100000,
            cpu_quota=100000
        )

        blockchain=net.addDocker(
            "blockchain",
            ip=f'{n["blockchain_ip"]}/{server_prefix}',
            defaultRoute=f'via {n["router_server_ip"]}',
            dimage="tv2-blockchain:1.0" if blockchain_enabled else IMAGE,
            network_mode="none",
            mem_limit="1g",
            cpu_period=100000,
            cpu_quota=100000
        )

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

        edge.cmd(f'ip route replace default via {n["router_edge_ip"]} dev edge-eth0')
        ipfs.cmd(f'ip route replace default via {n["router_server_ip"]} dev ipfs-eth0')
        blockchain.cmd(f'ip route replace default via {n["router_server_ip"]} dev blockchain-eth0')

        print("\n=== DOCKER TESTBED ===")
        print(f"WAN bandwidth: {bandwidth} Mbps")
        print(f'WAN delay: {n["delay_ms"]} ms')
        print(f'WAN loss: {n["loss_percent"]}%')

        return net

    except BaseException:
        stop_network(net)
        raise

def run_docker_tests(net):
    client=docker.from_env()

    print("\n=== DOCKER CONTAINER CONFIGURATION ===")

    for name in ["edge","ipfs","blockchain"]:
        container=client.containers.get(f"mn.{name}")
        host=container.attrs["HostConfig"]

        print(f"\n--- {name} ---")
        print(f'Image: {container.attrs["Config"]["Image"]}')
        print(f'Status: {container.status}')
        print(f'Network mode: {host["NetworkMode"]}')
        print(f'RAM limit: {host["Memory"]/1024**3:.2f} GiB')
        print(f'CPU quota: {host["CpuQuota"]}')
        print(f'CPU period: {host["CpuPeriod"]}')

        if host["CpuPeriod"]>0:
            print(f'CPU limit: {host["CpuQuota"]/host["CpuPeriod"]:.2f} vCPU')

    print("\n=== NETWORK TOPOLOGY ===")

    for link in net.links:
        print(f"{link.intf1} <--> {link.intf2}")

    run_tests(net)

def main():
    config=load_config()

    parser=argparse.ArgumentParser()
    parser.add_argument(
        "--bandwidth",
        type=float,
        choices=config["network"]["bandwidth_profiles_mbps"]
    )
    parser.add_argument("--test",action="store_true")
    parser.add_argument("--services-test",action="store_true")
    parser.add_argument("--blockchain",action="store_true",help="Enable experimental Anvil RPC")
    parser.add_argument("--network-only",action="store_true")
    parser.add_argument("--clean",action="store_true",help="Remove old TV2 containers and exit; stop old testbed first")
    args=parser.parse_args()
    if args.clean:
        clean_containers(force=True)
        return
    if args.network_only and (args.services_test or args.blockchain):
        parser.error("--network-only cannot be combined with service options")

    check_images(args.blockchain)
    clean_containers()
    setLogLevel("info")
    net=build_network(config,args.bandwidth,args.blockchain)

    try:
        if not args.network_only:
            start_ipfs(net,config)
        if args.blockchain:
            start_blockchain(net,config)
        if args.test:
            run_docker_tests(net)
        if args.services_test:
            test_services(net,config,args.blockchain)
        if not args.test and not args.services_test:
            CLI(net)
    finally:
        stop_network(net)

if __name__=="__main__":
    main()
