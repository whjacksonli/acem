# certctl.sh — Linux 证书申请与自动续期脚本

面向 **Linux 服务器** 的轻量级 Bash 脚本，统一管理：
- **本地私有根 CA + 自签证书**：一次生成根 CA 并导入信任库，后续签发的所有域名 / 通配符 / IP 证书自动受信任。
- **90 天公共受信任证书**：基于 `acme.sh` Standalone 模式（临时监听 80 端口），默认使用 Let's Encrypt（可选 ZeroSSL）。
- **到期前自动更新**：通过 `crontab` 每日巡检，到期前默认 30 天自动续期自签与 90 天证书。

---

## 环境依赖

- 通用：`bash`、`openssl`、`crontab`
- 申请 90 天证书（Standalone 模式）额外需要：`curl`、`socat`，以及 **80 端口空闲且已放行公网入站**

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y openssl curl socat cron

# RHEL / CentOS / Rocky / Alma
sudo yum install -y openssl curl socat cronie
```

---

## 目录结构

证书默认存放在 `/etc/ssl/certctl/`（可通过 `--out-dir` 或环境变量 `CERTCTL_DIR` 覆盖；写入系统目录通常需要使用 `root` 或 `sudo` 执行）：

```text
/etc/ssl/certctl/
├── ca/
│   ├── rootCA.key          # 本地私有根 CA 私钥（权限 600）
│   └── rootCA.crt          # 本地私有根 CA 证书（导入客户端/浏览器信任库）
├── example.com/
│   ├── fullchain.pem       # 完整证书链（推荐给 Nginx 等服务使用）
│   ├── cert.pem            # 域名证书
│   ├── privkey.pem         # 私钥（权限 600）
│   └── meta.conf           # 申请参数元数据（供自动续期使用）
└── renew.log               # crontab 自动续期日志
```

---

## 使用指南

### 1. 本地私有根 CA 与自签证书

首次直接执行 `selfsigned` 时会自动初始化默认根 CA，也可以先手动指定根 CA 名称：

```bash
# （可选）初始化本地私有根 CA（默认有效期 10 年）
./certctl.sh ca init --cn "My Internal Root CA"

# 查看根 CA 信息、SHA256 指纹与导入命令
./certctl.sh ca info

# 签发单域名自签证书（默认有效期 365 天，ECDSA P-256）
./certctl.sh selfsigned -d app.internal

# 签发多域名 + 通配符 + IP 混合自签证书
./certctl.sh selfsigned \
  -d app.internal -d "*.app.internal" -d 192.168.1.10 \
  --days 365 --renew-days 30 --key-type ec256
```

#### 将 `rootCA.crt` 导入信任库（导入一次即可信任所有后续签发证书）

- **Debian / Ubuntu**：
  ```bash
  sudo cp /etc/ssl/certctl/ca/rootCA.crt /usr/local/share/ca-certificates/certctl-root-ca.crt
  sudo update-ca-certificates
  ```
- **RHEL / CentOS / Rocky**：
  ```bash
  sudo cp /etc/ssl/certctl/ca/rootCA.crt /etc/pki/ca-trust/source/anchors/certctl-root-ca.crt
  sudo update-ca-trust
  ```
- **Windows / macOS 浏览器访问**：将 `/etc/ssl/certctl/ca/rootCA.crt` 下载到本机，双击导入到系统「受信任的根证书颁发机构」（Windows）或「钥匙串访问 -> 系统 -> 始终信任」（macOS）。

---

### 2. 申请 90 天公共受信任证书（Standalone 模式）

前提：域名 DNS 已解析到本机公网 IP，且本机 **80 端口空闲**。首次运行时脚本会自动安装 `acme.sh`（带 `--nocron`，避免与本脚本的 crontab 冲突）。

```bash
# 申请 90 天 Let's Encrypt 证书
./certctl.sh acme -d example.com -d www.example.com --email admin@example.com

# 先用测试环境演练（不计入正式频控）
./certctl.sh acme -d example.com --email admin@example.com --staging

# 如需改用 ZeroSSL（90 天）
./certctl.sh acme -d example.com --ca zerossl --email admin@example.com
```

> 若 80 端口被其他进程占用，脚本会在申请/续期前自动检测到并报错提示，可执行 `ss -tlnp 'sport = :80'` 排查。

---

### 3. 查看状态与自动续期（crontab）

```bash
# 查看所有受管证书的状态、到期时间与剩余天数
./certctl.sh list

# 手动触发一次续期检查（仅更新即将到期的证书）
./certctl.sh renew

# 强制续期指定证书
./certctl.sh renew -d app.internal --force

# 一键安装 crontab 每日自动续期任务（默认每天 03:30 检查，到期前 30 天自动更新）
sudo ./certctl.sh cron install

# 自定义 cron 计划与续期阈值
sudo ./certctl.sh cron install --schedule "0 4 * * *" --renew-days 30

# 查看 / 移除 crontab 定时任务
sudo ./certctl.sh cron status
sudo ./certctl.sh cron remove
```

---

## Nginx 配置示例

自签证书与 90 天证书路径结构完全一致，切换证书类型无需改动 Nginx 配置：

```nginx
server {
    listen 443 ssl;
    server_name example.com;

    ssl_certificate     /etc/ssl/certctl/example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/certctl/example.com/privkey.pem;
}
```
