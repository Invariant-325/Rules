# Mihomo 分流规则 v3.1

此目录只包含公开规则。保留仓库根目录原有的订阅转换模板。

- [rules.yaml](dist/rules.yaml) 是兼容原有分组的规则片段，仅含 rules 和 rule-providers。
- [compact.yaml](dist/compact.yaml) 是可选的精简版。保留 compact.json 中 keep 列出的节点组，再合并其中的服务组。
- [rule_provider](dist/rule_provider) 存放上述两份配置共用的本地 MRS 文件。
- [rules.gz](dist/rules.gz) 是仅含规则与 MRS 的数据包，供独立更新器使用。不能直接作为订阅导入。
- [stats.json](dist/stats.json) 记录上一次生成的规模。

## 修改和重建

自用列表在仓库根目录。sources.json 指定顺序、策略组、文件路径和 IPv6 分类。保持条目顺序与 build.py 的例外索引对应。local 读取同一提交的文件，bm 和 acl 分别取自 [blackmatrix7](https://github.com/blackmatrix7/ios_rule_script/tree/master/rule/Clash) 和 [ACL4SSR](https://github.com/ACL4SSR/ACL4SSR/tree/master/Clash)。cn6.txt 是已审核的国内 IPv6 边界，来自 [运营商 IPv6 聚合列表](https://ispip.clang.cn/all_cn_ipv6.txt) 的快照。境外公网 IPv6 使用手动组，不向直连兜底。更新国内边界时请与实际路由表一起核对。

使用 Python 3.11+ 和 Mihomo v1.19.36 运行 `python3 v3/build.py /path/to/mihomo`。脚本拒绝空列表、异常规模或无法验证的 MRS。在所有输入校验通过前不会发布新文件。输出采用无时间戳的压缩包，内容不变时不应产生提交。

此仓库不接收机场链接、节点缓存、完整运行配置、控制器凭据或客户端记录。各上游的规则数据遵循各自仓库的使用条款。
