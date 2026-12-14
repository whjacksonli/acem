# acem (`certctl`)

Linux 轻量级证书管理脚本：内置 **终端交互式菜单**，支持 **本地私有根 CA 自签证书**、**90 天公共证书（Standalone 80 端口）** 以及 **crontab 到期前自动续期**，证书统一存放在 `/etc/ssl/certctl/`。

## 一键安装

```bash
sudo curl -fsSL https://raw.githubusercontent.com/whjacksonli/acem/main/certctl.sh -o /usr/local/bin/certctl && sudo chmod +x /usr/local/bin/certctl
```

> 申请 90 天证书需提前安装 `socat` 并保持 80 端口空闲：
> `sudo apt install -y openssl curl socat cron`（CentOS/RHEL 用 `yum install -y openssl curl socat cronie`）

## 交互式界面（推荐）

安装后直接运行即可打开中文控制台，实时查看根 CA、证书统计与定时任务状态，按数字即可完成申请、查看、续期、开关定时任务与删除操作：

```bash
sudo certctl
```

## 常用命令行用法

```bash
# 1. 申请自签证书（首次自动创建本地私有根 CA，支持域名 / 通配符 / IP）
sudo certctl selfsigned -d app.internal -d "*.app.internal" -d 192.168.1.10

# 查看根 CA 信息（将 /etc/ssl/certctl/ca/rootCA.crt 导入客户端一次即可信任所有自签证书）
sudo certctl ca info

# 2. 申请 90 天 Let's Encrypt 证书（需域名已解析到本机且 80 端口空闲，测试可加 --staging）
sudo certctl acme -d example.com -d www.example.com --email admin@example.com

# 3. 开启每日自动续期（每天 03:30 检查，到期前 30 天自动更新）
sudo certctl cron install

# 4. 查看证书状态 / 手动续期 / 删除证书
sudo certctl list
sudo certctl renew
sudo certctl delete -d app.internal
```

## 输出路径（Nginx 示例）

自签与 90 天证书输出路径完全一致，位于 `/etc/ssl/certctl/<主域名>/`：

```nginx
ssl_certificate     /etc/ssl/certctl/example.com/fullchain.pem;
ssl_certificate_key /etc/ssl/certctl/example.com/privkey.pem;
```

更多参数可运行 `certctl help` 查看。
