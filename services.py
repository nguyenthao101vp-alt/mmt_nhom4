import json
import shlex
import time
import re

def checked(node,command):
    result=node.cmd(f"{command}; echo __EXIT__$?")
    result=re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]","",result)
    result=result.replace("\r","").strip()
    match=re.search(r"__EXIT__(\d+)\s*$",result)
    if not match or int(match.group(1))!=0:
        raise RuntimeError(f"{node.name}: {command}\n{result}")
    return result[:match.start()].strip()

def wait_ready(edge,command,server,log):
    for _ in range(30):
        try:
            return checked(edge,command)
        except RuntimeError:
            time.sleep(1)
    raise RuntimeError(server.cmd(f"cat {log}"))

def start_ipfs(net,config):
    node=net.get("ipfs")
    edge=net.get("edge")
    n=config["network"]
    address=n["storage_ip"]
    api=n["ipfs_api_port"]
    gateway=n["ipfs_gateway_port"]
    binary="/usr/local/bin/ipfs"
    checked(node,f"if test ! -f /data/ipfs/config; then {binary} init; fi")
    for command in [f"config Addresses.API /ip4/{address}/tcp/{api}",f"config Addresses.Gateway /ip4/{address}/tcp/{gateway}","bootstrap rm --all","config --json Discovery.MDNS.Enabled false"]:
        checked(node,f"{binary} {command}")
    node.cmd(f"{binary} daemon --offline > /tmp/ipfs.log 2>&1 &")
    print(wait_ready(edge,f"curl -fsS --max-time 2 -X POST http://{address}:{api}/api/v0/version",node,"/tmp/ipfs.log"))
    print("IPFS API: READY")

def rpc_command(config,method):
    n=config["network"]
    payload=json.dumps({"jsonrpc":"2.0","method":method,"params":[],"id":1})
    return f'curl -fsS --max-time 3 -H "Content-Type: application/json" -d {shlex.quote(payload)} http://{n["blockchain_ip"]}:{n["blockchain_port"]}'

def start_blockchain(net,config):
    node=net.get("blockchain")
    n=config["network"]
    node.cmd(f'anvil --host {n["blockchain_ip"]} --port {n["blockchain_port"]} --chain-id 31337 > /tmp/anvil.log 2>&1 &')
    result=wait_ready(net.get("edge"),rpc_command(config,"eth_chainId"),node,"/tmp/anvil.log")
    if json.loads(result).get("result")!="0x7a69":
        raise RuntimeError(f"Unexpected chain ID: {result}")
    print("Experimental Anvil RPC: READY",result)

def test_services(net,config,blockchain_enabled=False):
    edge=net.get("edge")
    n=config["network"]
    url=f'http://{n["storage_ip"]}:{n["ipfs_api_port"]}/api/v0'
    source="/video/test.mp4"
    target="/tmp/tv2-download.mp4"
    checked(edge,f"test -f {source}")
    result=checked(edge,f"curl -fsS --max-time 180 -F file=@{source} {url}/add")
    cid=json.loads(result)["Hash"]
    print("CID:",cid)
    checked(edge,f"curl -fsS --max-time 180 -X POST {url}/cat?arg={shlex.quote(cid)} -o {target}")
    print(checked(edge,f"sha256sum {source} {target}"))
    checked(edge,f"cmp {source} {target}")
    print("IPFS byte comparison: PASS")
    if blockchain_enabled:
        for method in ["web3_clientVersion","eth_chainId","eth_blockNumber"]:
            result=json.loads(checked(edge,rpc_command(config,method)))
            if "result" not in result:
                raise RuntimeError(str(result))
            print(method,result["result"])
        print("Blockchain RPC: PASS (no smart contract deployed)")
