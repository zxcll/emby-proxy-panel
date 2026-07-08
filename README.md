# Emby Root Reverse Proxy Panel for Linux

这是一个无 npm 第三方依赖的 Node.js 反向代理面板，适合在 Debian / Ubuntu 等 Linux 服务器上运行。它按 Cloudflare Worker 的思路实现：根路径直接反代 Emby/Jellyfin 前端，播放时 301/302/303/307/308 跳转到外部 CDN 或其他网站的地址会被重新包装回当前反代域名。

## 主要功能

- 根路径入口：访问 `http://服务器IP:3000/` 直接进入目标站，不需要输入 `/alias`。
- 备用路径入口：`http://服务器IP:3000/alias/...` 仍然可用，便于多节点管理。
- 域名绑定：可以给某个节点绑定一个或多个域名。
- 外部播放链接反代：`Location: https://cdn.example.com/video.m3u8` 会改写为本反代路径。
- m3u8 改写：绝对链接、相对分片、`#EXT-X-KEY URI="..."` 会改写到当前反代。
- Emby/Jellyfin `PlaybackInfo` JSON 改写。
- 中文管理面板。
- 白名单缓存：只缓存命中规则的图片和静态文件。
- 防误缓存视频：视频、音频、m3u8、ts、m4s、mp4、DASH 等播放内容永远不会写入缓存。
- 缓存容量上限：每个节点可以在面板设置缓存最大 MB，超过后自动清理最旧使用的缓存。

## 快速启动

```bash
unzip emby-root-proxy-panel-cachelimit.zip
cd emby-root-proxy-panel

export PORT=3000
export ADMIN_USER=admin
export ADMIN_PASS='change-this-strong-password'
export SESSION_SECRET="$(openssl rand -base64 32)"

npm start
```

打开管理面板：

```text
http://你的服务器IP:3000/_admin
```

新增节点建议：

```text
节点ID / 备用路径：main
Emby / Jellyfin 真实地址：http://127.0.0.1:8096
作为根路径入口：开启
允许外部 302 / 播放链接继续反代：开启
按白名单缓存 Emby 图片和静态文件：按需开启
缓存规则：
*/file/*
*/emby/Items/*/Images/*
缓存大小上限：例如 1024 MB
```

保存后访问：

```text
http://你的服务器IP:3000/
```

## 缓存规则说明

缓存规则按“真实目标路径”匹配，也支持在前面加域名限制；默认规则使用 * 表示任意真实域名：

```text
*/file/*
*/emby/Items/*/Images/*
```

规则命中后，程序还会继续检查扩展名和 `Content-Type`。以下内容不会被缓存：

```text
m3u8, mpd, ts, m4s, mp4, m4v, mkv, webm, mov, avi, flv,
mp3, aac, m4a, flac, ogg, opus, wav,
video/*, audio/*, application/*mpegurl*, application/dash+xml 等
```

也就是说，即使 `/file/*` 里出现视频文件，也不会写入本地缓存。

## 缓存容量上限

面板里的“缓存大小上限（MB）”是单节点缓存上限。每次写入缓存后，如果该节点缓存总量超过上限，会自动删除最旧使用的缓存文件，直到回到上限以内。

环境变量里也可以设置默认值：

```bash
export CACHE_MAX_BYTES=1073741824
```

面板保存后，节点配置会覆盖这个默认值。

## Nginx / HTTPS

参考 `nginx.conf.example`。如果通过 Nginx、Caddy 或 Cloudflare 访问，建议设置：

```bash
export TRUST_PROXY=true
export COOKIE_SECURE=true
```

## systemd

参考 `reverse-proxy-panel.service.example`。

## 安全提醒

部署到公网前务必修改 `ADMIN_USER`、`ADMIN_PASS`、`SESSION_SECRET`。不要把它配置成任意开放代理，只添加你自己有权限访问和反代的目标站。
