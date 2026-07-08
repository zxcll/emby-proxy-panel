#!/usr/bin/env bash
set -e

APP_NAME="emby-root-proxy-panel"
INSTALL_DIR="/opt/${APP_NAME}"

IMAGE_NAME="zxcll/emby-proxy-panel:latest"

echo "======================================"
echo " Emby Proxy Panel 一键安装脚本"
echo " Docker 镜像版"
echo "======================================"
echo

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 用户运行："
  echo "sudo bash install.sh"
  exit 1
fi

echo "请输入面板端口，默认 3000："
read -r PANEL_PORT
PANEL_PORT=${PANEL_PORT:-3000}

echo "请输入管理账号，默认 admin："
read -r ADMIN_USER
ADMIN_USER=${ADMIN_USER:-admin}

echo "请输入管理密码，留空则自动生成："
read -r ADMIN_PASS

if [ -z "$ADMIN_PASS" ]; then
  if command -v openssl >/dev/null 2>&1; then
    ADMIN_PASS=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)
  else
    ADMIN_PASS=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16)
  fi
fi

echo "请输入缓存大小上限，单位 MB，默认 1024："
read -r CACHE_MAX_MB
CACHE_MAX_MB=${CACHE_MAX_MB:-1024}

echo
echo "正在检查 Docker..."

if ! command -v docker >/dev/null 2>&1; then
  echo "未检测到 Docker，正在自动安装 Docker..."
  curl -fsSL https://get.docker.com | sh
  systemctl enable docker
  systemctl start docker
else
  echo "Docker 已安装。"
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "未检测到 docker compose 插件，请确认 Docker 是否安装完整。"
  exit 1
fi

echo
echo "正在创建安装目录：${INSTALL_DIR}"

mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

mkdir -p data cache

if [ -f ".env" ]; then
  BACKUP_ENV=".env.bak.$(date +%Y%m%d%H%M%S)"
  cp .env "$BACKUP_ENV"
  echo "检测到旧 .env，已备份为：$BACKUP_ENV"
fi

if command -v openssl >/dev/null 2>&1; then
  SESSION_SECRET=$(openssl rand -base64 32)
else
  SESSION_SECRET=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 48)
fi

cat > .env <<EOF
PANEL_PORT=${PANEL_PORT}
ADMIN_USER=${ADMIN_USER}
ADMIN_PASS=${ADMIN_PASS}
SESSION_SECRET=${SESSION_SECRET}
ADMIN_PATH=/_admin
ALLOW_EXTERNAL_ABSOLUTE=true
CACHE_ENABLED=true
CACHE_TTL_SECONDS=86400
CACHE_MAX_MB=${CACHE_MAX_MB}
EOF

cat > docker-compose.yml <<EOF
services:
  emby-root-proxy-panel:
    image: ${IMAGE_NAME}
    container_name: emby-root-proxy-panel
    restart: unless-stopped

    ports:
      - "\${PANEL_PORT:-3000}:3000"

    environment:
      PORT: "3000"
      ADMIN_USER: "\${ADMIN_USER:-admin}"
      ADMIN_PASS: "\${ADMIN_PASS}"
      SESSION_SECRET: "\${SESSION_SECRET}"
      ADMIN_PATH: "\${ADMIN_PATH:-/_admin}"

      ALLOW_EXTERNAL_ABSOLUTE: "\${ALLOW_EXTERNAL_ABSOLUTE:-true}"

      CACHE_ENABLED: "\${CACHE_ENABLED:-true}"
      CACHE_TTL_SECONDS: "\${CACHE_TTL_SECONDS:-86400}"
      CACHE_MAX_MB: "\${CACHE_MAX_MB:-1024}"
      CACHE_RULES: |
        */file/*
        */emby/Items/*/Images/*

    volumes:
      - ./data:/app/data
      - ./cache:/app/cache
EOF

echo
echo "正在拉取镜像：${IMAGE_NAME}"
docker compose pull

echo
echo "正在启动服务..."
docker compose up -d

SERVER_IP=$(hostname -I | awk '{print $1}')

echo
echo "======================================"
echo " 安装完成"
echo "======================================"
echo
echo "面板地址："
echo "http://${SERVER_IP}:${PANEL_PORT}/_admin"
echo
echo "管理账号：${ADMIN_USER}"
echo "管理密码：${ADMIN_PASS}"
echo
echo "安装目录：${INSTALL_DIR}"
echo
echo "常用命令："
echo "cd ${INSTALL_DIR} && docker compose logs -f"
echo "cd ${INSTALL_DIR} && docker compose restart"
echo "cd ${INSTALL_DIR} && docker compose down"
echo
