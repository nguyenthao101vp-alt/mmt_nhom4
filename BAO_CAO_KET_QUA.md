# Kết quả triển khai testbed mạng TV2

## Phạm vi và môi trường
Testbed sử dụng Ubuntu WSL2, Docker, Containernet, hai switch OVS, hai router Linux và ba container Edge, IPFS, Blockchain. Video MP4 thay thế camera vật lý. Edge giới hạn 2 vCPU/2 GiB, IPFS và Blockchain mỗi node 1 vCPU/1 GiB. Đây là giới hạn cấu hình, không phải mức sử dụng đo được.

## Quy hoạch địa chỉ
| Node/interface | IP/prefix | Gateway |
|---|---|---|
| Edge | 10.0.1.10/24 | 10.0.1.1 |
| R1 LAN | 10.0.1.1/24 | — |
| R1 WAN | 10.0.12.1/30 | — |
| R2 WAN | 10.0.12.2/30 | — |
| R2 LAN | 10.0.2.1/24 | — |
| IPFS | 10.0.2.10/24 | 10.0.2.1 |
| Blockchain | 10.0.2.20/24 | 10.0.2.1 |

R1 định tuyến 10.0.2.0/24 qua 10.0.12.2; R2 định tuyến 10.0.1.0/24 qua 10.0.12.1. HTB giới hạn tốc độ, NetEm tạo độ trễ 10 ms mỗi chiều; RTT bổ sung lý thuyết 20 ms. Loss cấu hình 0%.

## Kết quả mạng thực tế
Nguồn: results/docker_topology_{5,20,100}mbps.log (phiên bản trước khi bổ sung dịch vụ). Mỗi hướng kiểm tra 4 gói.

| WAN cấu hình | Edge→IPFS RTT trung bình | Edge→Blockchain | IPFS→Edge | Mất gói |
|---|---:|---:|---:|---:|
| 5 Mbps | 26,342 ms | 20,830 ms | 20,621 ms | 0/12 |
| 20 Mbps | 26,014 ms | 20,705 ms | 20,832 ms | 0/12 |
| 100 Mbps | 25,928 ms | 20,945 ms | 20,505 ms | 0/12 |

HTB rate/ceil tương ứng 5, 20, 100 Mbit; NetEm 10 ms trên hai WAN interface. RTT cao hơn ở phép ping đầu có thể do ARP khởi tạo, chưa đo riêng nguyên nhân.

## Video và lưu trữ
Nguồn results/video_metadata.csv: H.264, 1920×1080, 25 FPS, 15 s, bitrate video 3,976990 Mbps, bitrate container 3,983052 Mbps, 7.468.223 bytes. Giả định lý thuyết 4 Mbps, 50 sự kiện/ngày/camera, IDA(6,4) hệ số 1,5.

| Ngày | Liên tục (GB) | Sự kiện (GB) | Sự kiện + IDA (GB) |
|---|---:|---:|---:|
| 1 | 43,2 | 0,375 | 0,5625 |
| 7 | 302,4 | 2,625 | 3,9375 |
| 30 | 1296 | 11,25 | 16,875 |
| 365 | 15768 | 136,875 | 205,3125 |

Giảm 99,13% và 98,70% so với lưu liên tục; chưa tính overhead thực tế. Với 8 camera cùng tần suất sự kiện, nhân các giá trị với 8. Thiết kế vật lý dự kiến 8 camera, PoE budget 160 W, VLAN 10/20/30/99, VPN site-to-site và firewall mặc định deny; chưa triển khai vật lý.

## Kiểm thử dịch vụ tích hợp
Nguồn results/full_test_{5,20,100}mbps.log, thực nghiệm trên laptop TV2.

| Kiểm thử | 5 Mbps | 20 Mbps | 100 Mbps |
|---|---|---|---|
| IPFS API | READY | READY | READY |
| Anvil RPC | READY | READY | READY |
| Upload/download MP4, cmp | PASS | PASS | PASS |
| JSON-RPC | PASS | PASS | PASS |

Kubo 0.43.2, Anvil 1.5.1, chain ID 31337, block 0. CID: `QmfL2czfEPCsVdP2YqoGK9PjujDZsv4ApAvLf1ikMnkDkU`. SHA-256 gốc và tải về giống nhau: `ac37523546c0fe8f75290dee8ed67b134e2457b5b78f9707144ba47faa68af02`.

## Giới hạn
Chưa đo throughput, chưa triển khai VLAN/NAT/firewall thực tế, chưa kiểm thử Swarm nhiều node, chưa có smart contract/client chính thức, AES-GCM/IDA/AI chưa tích hợp. Anvil chỉ là môi trường thử nghiệm. Bind mount đã cấu hình và người vận hành xác nhận kiểm tra lưu bền vững, nhưng ZIP không chứa log PERSISTENCE_PASS riêng. Cảnh báo HTB và interface xuất hiện trong log nhưng không ngăn các bài kiểm thử dịch vụ. Không suy diễn rằng toàn bộ hệ thống hybrid đã hoàn thành. Các thay đổi dọn container và script trong bản bàn giao chưa chạy trên Docker thực tế.
