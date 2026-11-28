# Contributing

Thanks for helping improve Pelican OAuth Provider. Security, standards compliance, and clear reviewable changes are the project's priorities.

## Before you start

- Read [AGENTS.md](AGENTS.md) and [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).
- Search existing issues and pull requests to avoid duplicate work.
- Open an issue before implementing a breaking protocol change, a new grant, a new scope, or a new trust boundary.
- Report vulnerabilities privately using the process in [SECURITY.md](SECURITY.md).

## Development setup

1. Use PHP 8.4 or newer for Pelican integration work.
2. Fork the repository and create a focused branch.
3. Install the isolated plugin dependencies:

   ```bash
   cd oauth-provider
   composer install --no-interaction --no-scripts --no-plugins
   ```

4. Run the current test suite:

   ```bash
   composer test
   ```

5. For Pelican integration, install the plugin folder into a development Pelican panel and follow [docs/TESTING.md](docs/TESTING.md).

Do not commit `vendor/`, `.env`, signing keys, generated client secrets, or local research directories.

## Change requirements

Every pull request should:

- Solve one coherent problem.
- Include tests for new or changed security behavior.
- Preserve backward compatibility unless the change is explicitly approved.
- Update documentation affected by the change.
- Avoid unrelated formatting or refactoring.
- Include a clear test plan and known limitations.
- Never include real credentials, tokens, private keys, or user data.

Authentication and authorization changes require particular care. Explain the threat being addressed, the server-side control, and how replay, escalation, and bypass attempts are tested.

## Code style

- Follow PSR-12 and use `declare(strict_types=1)`.
- Use typed properties, return types, and constructor promotion.
- Keep classes focused and dependencies explicit.
- Prefer Laravel and League primitives over custom protocol or cryptography implementations.
- Validate at the HTTP boundary and again where protocol state is consumed.
- Use parameterized database access.
- Do not catch exceptions merely to hide failures; return safe protocol errors at the controller boundary and preserve internal diagnostics.

## Commit and pull request guidance

Use concise, descriptive commit messages. Pull requests should explain:

1. What changed.
2. Why it changed.
3. How it was tested.
4. What remains unverified.

Do not rewrite shared history or force-push a protected branch. Keep generated files and dependency changes reviewable.

## Review process

Maintainers will review correctness, security boundaries, protocol compliance, test coverage, and compatibility with the declared Pelican version. Changes may require revision before merge.

By contributing, you agree that your contributions are provided under the repository's [MIT License](LICENSE).
