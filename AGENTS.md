# GPTResearcherChatGPT

- 代码提交、PR 合并、同步与共享边界遵守 [CONTRIBUTING.md](CONTRIBUTING.md)。历史任务授权、私人账号及生产数据权限不随源码共享转移给其他成员或 Agent。

## 合并前验证

向 `main` 的改动通过 PR 提交。按 upstream.json 安装上游后运行 `python -m unittest -v test_provider test_mcp_state test_proxy_dns`。钥匙串适配变化另在 macOS 使用验证脚本和合成条目。 仅在当前候选提交的 GitHub Actions 检查 `pr-gate` 成功、没有冲突或有效的变更请求时合并。更新候选提交后重新验证。
