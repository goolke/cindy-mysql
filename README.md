# cindy-mysql

Cindy 插件 **MySQL**（插件 id `mysql-vault`）：让 AI 查询、修改和导出 MySQL 数据库，并能自动解密用 `AES_ENCRYPT` 加密的字段。

- `mysql_ping`：测试连接，查看账号权限和安全提醒
- `mysql_schema`：查看表结构，可合并数据字典里的中文名、用途和已知的坑
- `mysql_dictionary`：登记或更新数据字典（表和字段的中文名、用途、已知的坑），取消登记
- `mysql_query`：只读查询（单条语句，只读事务）
- `mysql_execute`：新增、更新、删除记录或修改表结构（拦截账号、授权类语句）
- `mysql_export`：把查询结果导出成 Parquet（默认）或 CSV，附带 pandas 读取代码，数据不经过对话；超过 45 秒未完成自动转入后台继续导出，避免工具超时
- `mysql_export_status`：查询、等待或取消 `mysql_export` 转入后台的导出任务

### 导出提速

默认已经走快的方式，一般不用传参数：

- **网络压缩默认开启**（`compress`）。数据库不支持时自动按不压缩传输，不影响文件内容。
- **自动并行**：结果预计不少于 1 万行、是普通明细查询，且 SELECT 结果里有整数主键（如 `id`）时，自动按主键分段，用 4 个连接同时拉取，最后按主键顺序合成一个文件。某个连接明显慢或断线时，它的分段交给其它连接继续拉。并行导出会额外占用 3 个数据库连接（`parallel:8` 时 7 个）；账号的连接数上限很小时传 `parallel:1`。
- 带 GROUP BY、DISTINCT、UNION、LIMIT，或按其它列 ORDER BY 的查询照旧单连接导出，`note` 里会说明原因。

需要时可以手动指定：

| 参数 | 用途 |
|---|---|
| `parallel` | 1–8 个连接。百万行以上的表传 8；传 1 强制单连接 |
| `split_by` | 指定分段列（整数、有索引、在 SELECT 结果里，导出期间不会被修改）。默认自动用主键；分段后文件按这一列升序，SQL 里按其它列的 ORDER BY 不生效 |
| `compress` | 传 false 关闭网络压缩 |
| `gzip` | CSV 输出 `.csv.gz` |

写导出 SQL 的建议：把主键 `id` 放进 SELECT（关联查询放主表的 id）；两个表都有的同名列要起别名，否则退回单连接；排序在 pandas 里做，不要 ORDER BY 其它列；只要汇总数字时用 `mysql_query` 加 GROUP BY，不要导出明细。

数据库密码和字段解密密钥保存在 Cindy 的加密凭证里，只在需要时交给插件的 Node 工作进程，不会出现在对话、查询结果或日志里。本仓库不包含任何连接信息、密码或密钥。

## 安装

1. 从 [Releases](../../releases) 下载最新的 `mysql-vault-<版本>.cindy`，在 Cindy 里导入。
2. 打开插件设置页，填写主机、端口、用户名、数据库名，保存数据库密码；有加密字段的话，再填加密列和字段解密密钥。
3. 点“测试连接”确认能连上。

## 数据字典（可选）

库里的注释常常不全，也写不下「这张表一行代表什么」「这个字段有什么坑」。可以在库里建一张说明表作为数据字典，在插件设置的连接信息里填上「数据字典」（可选项），`mysql_schema` 返回表清单和字段时会自动合并：

```sql
CREATE TABLE guide_note (
  db_name     VARCHAR(64)  NOT NULL,
  table_name  VARCHAR(64)  NOT NULL,
  column_name VARCHAR(64)  NOT NULL DEFAULT '' COMMENT '空字符串=表级说明',
  cn_name     VARCHAR(100) NULL COMMENT '中文名，优先于库里的注释',
  note        TEXT NULL COMMENT '表：一句话用途；字段：取值含义',
  pitfall     TEXT NULL COMMENT '已知的坑',
  verified_at DATE NULL COMMENT '最近核对日期',
  PRIMARY KEY (db_name, table_name, column_name)
);
```

- 表清单只返回中文名和一句话用途，有坑的表标 `hasPitfall`；传 `table` 才返回坑和字段说明。
- 「额外可查看的库」：默认库之外，`mysql_schema` 还能查看这些库。配置了数据字典时，额外库默认只列出在数据字典里登记过（有表级说明）的表，并在 `hints` 里提示还有未登记的表没列出；用 `database` 参数可以列出全部，用 `pattern` 按名称查找。
- 数据字典读取失败时不影响查表结构，只在 `hints` 里提示。
- 登记新表、修改或取消说明用 `mysql_dictionary`：只覆盖给出的项，复核日期自动更新为当天，表名和字段名会先核对是否真实存在（是否需要确认跟随任务的权限设置）。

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
