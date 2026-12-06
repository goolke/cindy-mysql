# cindy-mysql

Cindy 插件 **MySQL**（插件 id `mysql-vault`）：让 AI 查询、修改和导出 MySQL 数据库，并能自动解密用 `AES_ENCRYPT` 加密的字段。

- `mysql_ping`：测试连接，查看账号权限和安全提醒
- `mysql_schema`：查看表结构
- `mysql_query`：只读查询（单条语句，只读事务）
- `mysql_execute`：新增、更新、删除记录或修改表结构（拦截账号、授权类语句）
- `mysql_export`：把查询结果导出成 CSV，附带 pandas 读取代码，数据不经过对话

数据库密码和字段解密密钥保存在 Cindy 的加密凭证里，只在需要时交给插件的 Node 工作进程，不会出现在对话、查询结果或日志里。本仓库不包含任何连接信息、密码或密钥。

## 安装

1. 从 [Releases](../../releases) 下载最新的 `mysql-vault-<版本>.cindy`，在 Cindy 里导入。
2. 打开插件设置页，填写主机、端口、用户名、数据库名，保存数据库密码；有加密字段的话，再填加密列和字段解密密钥。
3. 点“测试连接”确认能连上。

## 目录

- `ghost.json`：插件清单
- `main.js`：插件后台，负责参数检查和调用工作进程
- `src/worker.js`：数据库工作进程源码（mysql2 + AES 加解密）
- `node/worker.cjs`：由 `src/worker.js` 打包出的产物，随插件一起发布
- `settings.html` / `settings.js` / `settings.css`：设置页
- `assets/icon.png`：插件图标

## 修改和发布

1. 安装依赖：`npm install`
2. 修改 `src/worker.js` 后重新构建：`npm run build`（生成 `node/worker.cjs`）
3. 把 `ghost.json` 里的 `version` 改成新版本号，并更新 `releaseNotes`
4. 用 Cindy Forge 打包或安装，得到 `mysql-vault-<版本>.cindy`
5. 建 Release，标签写成 `v<版本>`，附件放刚打包的 `.cindy`：
   `gh release create v<版本> mysql-vault-<版本>.cindy --repo goolke/cindy-mysql`
