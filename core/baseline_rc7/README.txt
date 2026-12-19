# DNS 管家模块源码交付包

## 来源
- 从真机 `/data/adb/modules/phone-dns-manager` 完整备份提取（v2.0.0-rc7 / versionCode 206）
- 提取时间：2026-12-18 22:20；真机当前仍是此原始版本，未被修改
- 本包为**原始未改动源码**（本地工作副本曾改过 dns.sh 一处，未采用，本包不含该改动）

## 目录结构
- `phone-dns-manager/module.prop`  模块元数据
- `phone-dns-manager/service.sh` `action.sh` `uninstall.sh`  生命周期
- `phone-dns-manager/bin/`  命令中心 pdm-ctl、事件引擎 event-loop.sh、reconcile.sh、power.sh、iprt、域名/网段列表
- `phone-dns-manager/lib/`  common / probe / policy / firewall / dns / apps / home / play 八大库
- `phone-dns-manager/webroot/`  WebUI（index.html / app.js / style.css / appnames.js / icon.svg）
- `【附】DNS管家模块重构设计方案_20261218.md`  完整诊断 + 重构方案（31 章 6 部分）

## 排除项
- 二进制：chinadns-ng (585KB)、dnsproxy (11MB)——非源码，如需可从备份包 pdm_backup.tar.gz 取
- 历史 .bak / .regress 备份文件——避免混淆
- LICENSE 文件

## 关键提示
1. 设备无源码编译需求，改动直接改 .sh / webroot 文件即可生效（shell 脚本 + 静态前端）。
2. 改脚本交付前必须去掉 CRLF（设备 mksh 不认 \r\n），用 `python` replace 后设备 `sh -n` 复验。
3. `china-v4.txt` 有 sha256 硬校验（f57818a8...4138 行），改动会导致智能直连永久失效。
4. 查询 1615/1616/1617 表必须用 bin/iprt（unshare -m 挂 tmpfs 写 rt_tables）。
5. 所有写规则集中在 policy_reconcile，WebUI 只走 pdm-ctl，不要新增写点。
