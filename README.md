# tor-route-web

Tor proxy chạy trên host (Render/Fly/Northflank) + `torbridge.py` để máy bạn dùng SOCKS5 của Tor như thể nó ở local.

## Thành phần

- `torweb.py` — service: bật Tor trong container, mở `/status`, `/exit`, `/country`, `/newip`, `/healthz`, `/download/extension.zip` và `/tunnel` (ống 2 chiều chunked, bảo vệ bằng `TOR_API_TOKEN`).
- `torbridge.py` — chạy trên máy owner: mở `127.0.0.1:9050`, mỗi kết nối được bọc HTTPS tới `/tunnel`, nên mạng chặn Tor trực tiếp vẫn dùng được.
- `extension.zip` — Chrome MV3 "Tor Route".

## Dùng

```bash
# server (đã deploy trên Render thì bỏ qua)
PORT=10000 TOR_API_TOKEN=<token> python3 torweb.py

# máy owner
python3 torbridge.py --server <host> --token <token>
# rồi trỏ extension vào SOCKS5 127.0.0.1:9050
```

## Biến môi trường

| Tên | Mặc định | Việc |
|---|---|---|
| `PORT` | 10000 | cổng HTTP |
| `TOR_API_TOKEN` | (trống) | token bắt buộc cho API và tunnel |
| `TOR_SOCKS_PORT` | 9050 | cổng SOCKS nội bộ của Tor |
| `TOR_CONTROL_PORT` | 9051 | control port |
| `TORWEB_DIR` | /tmp/torweb | nơi đặt torrc/data/log |
| `TORWEB_UPSTREAM` | 127.0.0.1:9050 | đích của `/tunnel` |

## Lưu ý

- Render free ngủ sau ~15 phút không có request; tỉnh dậy mất ~1-2 phút (Tor bootstrap lại).
- Tor exit IP bị Discord/Cloudflare gắn cờ; đừng dùng cho token Discord đang sống.
