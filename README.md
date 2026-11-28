# VPN Gate → Bettbox

## 部署
1. 在 GitHub 创建公开仓库 `vpngate-bettbox`，默认分支 `main`，初始化 README。
2. 将本项目的 `convert.py`、`test_convert.py`、`README.md` 及 `.github/workflows/update.yml` 放到仓库对应路径，提交至 main。
3. 在 Settings → Actions → General 确认允许 Actions 及工作流写入仓库；组织策略和分支保护可能限制写入。
4. Actions → Update VPN Gate subscription → Run workflow → main → Run workflow。
5. 成功后，仓库根目录出现 `sub.yaml`。
6. 在 Bettbox 新建远程配置，地址为 `https://raw.githubusercontent.com/你的用户名/vpngate-bettbox/main/sub.yaml`。建议更新周期 30 分钟。

## 验证
本地离线测试：`python3 -m unittest -v`。联网生成：`python3 convert.py`。检查生成文件：`python3 -m json.tool sub.yaml`。JSON 是 YAML 1.2 的子集。
GitHub Actions 日志显示候选节点数量及拒绝原因。若抓取或转换失败，不会提交新的订阅，保留旧版本。Bettbox 导入、切换节点并测速；需要实测握手及公网出口。

## 技术决策与边界
- UTC 每小时第 17、47 分钟执行，GitHub 不保证准点执行；公开仓库长期无活动可能停用定时任务。
- 仅处理官方 API 返回的所有地区候选节点，不限数量；严格拒绝未知指令及不支持的加密算法，因而可能漏掉实际能工作的节点。仅使用公开 IP，不保存私人配置。
- 对域名 remote 使用官方 CSV 公布的 IP，避免动态域名变化；端口与传输协议来自 OVPN。认证证书从公开配置复制，用户名密码模式使用 VPN Gate 公共凭据 vpn/vpn。
- 不关闭证书校验。没有进行真实 TLS 握手，静态筛选不能证明连接成功。测试使用模拟证书，仅验证解析和结构。
- 公共订阅不应存放私有凭据；公共 VPN 不适合敏感业务。切换完整配置会改变原有路由规则，原订阅应保留。
- 本项目尚未实际部署。当前执行环境 DNS 无法解析 VPN Gate，未能执行实时端到端测试。

## 参考
- https://wiki.metacubex.one/en/config/proxies/openvpn/
- https://www.vpngate.net/api/iphone/
- https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule
