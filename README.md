# TV2 — Testbed mạng Hybrid Blockchain–IPFS

## 1. Trạng thái bàn giao
Bản gốc trong ZIP ngày 29/11/2026 đã chạy thành công trên Ubuntu WSL2 của TV2: Docker/Containernet, Kubo 0.43.2, Anvil 1.5.1 và ba cấu hình WAN 5/20/100 Mbps. Bản bàn giao bổ sung dọn container, kiểm tra image và script chạy tổng hợp; các thay đổi này cần chạy lại trên laptop. Log gốc không bị ghi đè. Xem BAO_CAO_KET_QUA.md.

## 2. Chạy trên laptop hiện tại
Giải nén vào thư mục mới, mở Ubuntu và cd vào thư mục chứa config.json. Thoát mọi phiên testbed cũ. Không cần cài lại Docker, Containernet hoặc build lại image đã có.

```bash
sudo docker images
```
Nếu thiếu image, build theo thứ tự (không dùng --progress với legacy builder):
```bash
sudo docker build -t tv2-node:1.0 .
sudo docker build -t tv2-ipfs:1.0 docker/ipfs
sudo docker build -t tv2-blockchain:1.0 docker/blockchain
```
Dockerfile Anvil dùng tag stable, lần build mới có thể khác phiên bản 1.5.1 đã kiểm chứng.

## 3. Dọn testbed và chạy
Chỉ khi đã thoát phiên testbed cũ, nếu còn container đang chạy:
```bash
sudo ~/containernet/venv/bin/python src/docker_topology.py --clean
```
Nếu còn tài nguyên OVS/veth cũ, chỉ khi không có lab Mininet khác đang chạy: `sudo mn -c`.
Chương trình tự dọn container đã dừng khi khởi chạy, từ chối container đang chạy và thử dọn container khi kết thúc. Không chạy hai testbed đồng thời. Không xóa image hay kho IPFS.

Chạy tương tác với cả hai dịch vụ:
```bash
sudo ~/containernet/venv/bin/python -u src/docker_topology.py --blockchain
```
Thoát bằng `exit`. Bỏ --blockchain nếu chỉ cần IPFS. IPFS lưu tại ~/tv2-data/ipfs; video mount chỉ đọc tại /video. IPFS offline, Anvil là chain thử nghiệm tạm thời.

## 4. Kiểm thử và lưu log mới
```bash
bash run_all.sh
```
Script chạy ba mức WAN, in cấu hình Docker, ping, traceroute, HTB/netem, upload/download video và JSON-RPC. Log mới ở results/new/; script dừng khi Python lỗi. Ping là chẩn đoán cần đọc log, không tự chấm PASS. Không phải benchmark throughput.

Kiểm tra nhanh:
```bash
grep -E 'WAN bandwidth|packet loss|READY|PASS|Traceback' results/new/*.log
```
Kiểm chứng lưu bền vững: khởi chạy lại CLI, không upload trước, tải CID cũ và so sánh:
```text
edge curl -fsS -X POST 'http://10.0.2.10:5001/api/v0/cat?arg=QmfL2czfEPCsVdP2YqoGK9PjujDZsv4ApAvLf1ikMnkDkU' -o /tmp/persistence.mp4
edge cmp /video/test.mp4 /tmp/persistence.mp4 && echo PERSISTENCE_PASS
```

## 5. Bàn giao TV1/TV6
Edge 10.0.1.10; IPFS API http://10.0.2.10:5001; gateway cấu hình http://10.0.2.10:8080 (chưa kiểm thử); EVM RPC http://10.0.2.20:8545, chain ID 31337. Các địa chỉ chỉ trong testbed. Chạy client trong Edge. Từ terminal Ubuntu thứ hai, khi testbed đang chạy, có thể chép thư mục code của nhóm vào Edge bằng `sudo docker cp /duong/dan/code mn.edge:/tmp/client` rồi trong CLI chạy `edge python3 /tmp/client/client_api.py` với tham số thực tế của nhóm. Cài dependencies theo yêu cầu client; chưa có client chính thức nên chưa kiểm chứng lệnh chạy cụ thể. Không công khai RPC/API hoặc dùng khóa Anvil cho tài sản thật.

## 6. Phân tích video
```bash
python3 src/video_storage.py --video video/test.mp4
```
Cần ffprobe. CSV/SVG là tính toán lý thuyết 4 Mbps, 50 sự kiện/ngày/camera, 15 giây, IDA(6,4). File cũ ở results/original. Video thật 7.468.223 bytes.
