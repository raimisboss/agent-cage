---
trigger: model_decision
description: Read before building, changing or fixing any software, script, website or automation, in any repository.
---

# Build and fix workflow

Read this before building or fixing software (Raimis, 1 January 2027). It gives the order of work. The repository's `AGENTS.md` holds the detailed rules and its own commands, and wins where it is stricter.

For a clear, low-risk fix, keep each step to a line or skip it if it doesn't apply. Never skip steps 1, 5, 6, 7 and 8.

## 1. Look first

- Read the repository's `AGENTS.md` and the rule files it names for this task.
- Update from GitHub. Check open pull requests and branches for work on the same thing.
- Read the code, tests and notes the change touches.

## 2. Agree what done means

- State the result Raimis should see and how it will be checked. If the request uses words such as "10/10", "world-class" or "production-ready", turn them into conditions that can be tested, such as invalid input, timeouts, refused permissions, empty states and repeated actions. Don't add abstractions, comments or praise to look better.
- For larger work, write a short specification in the pull request before the code: behaviour, edge cases, failure modes, what's out of scope and the files to change. Don't add a separate `SPEC.md`.
- For a new product or feature, name the assumption most likely to sink it and test that first.
- Ask only about choices that change the work. Say which assumptions you made.

## 3. Find the cause or choose the approach

- **Fixing:** before changing code, reproduce the problem and trace its cause through callers, state and edge cases. Then make the smallest change that fixes it fully, not the first one that silences an error.
- **Three strikes:** if three attempts haven't fixed a bug or failing test, stop. Write down what was tried, what failed and your current theories, then ask Raimis to continue in a fresh session.
- **Building:** look for something in the repository to reuse. Choose the simplest approach that meets the goal.
- **Option check, for larger tasks:** before coding, briefly compare two workable approaches: the simplest safe one and a stronger architectural one. Give the trade-offs in reliability, maintainability and complexity, recommend one and say why.
- Search for everything that depends on what you will change or remove, and say what could break.

## 4. Build on a branch

- One task, one branch, one editing owner. Make the smallest complete change.
- **Clean starting point:** before a larger refactor, run `git status` and make sure no tracked file has uncommitted changes. If your change breaks passing tests or drifts out of scope, go back to that point instead of patching on top. Undo only your own changes.
- Keep secrets, customer data and private drafts out of the repository.
- **Design:**
  - Keep business logic separate from storage, network calls and screens, so it can be tested alone.
  - Check outside input where it enters: requests, files, settings and database rows.
  - Handle timeouts, empty results and refused permissions on purpose.
  - Deny access by default. Use parameterised queries, and escape untrusted output.
  - Keep secrets, personal data and raw error details out of logs and user messages.
- **No fake success:** leave no hidden placeholders, mock data in production code or swallowed errors. Don't silence a type or linter warning without stating the reason beside it.

## 5. Test

- Write the test before the code where practical. For a fix, see the test fail without the fix, for the expected reason, and pass with it.
- Never delete, skip or weaken a test to get a pass. If a test is wrong, explain why before changing it.
- **No shallow tests:** every test must check a real return value, state change or failure path. A test that only shows something exists, or only checks its own mocks, doesn't count. Mocks may stand in for outside services.
- Before any review, run the type check, linter, build and tests, where the project has them. Fix the cause of a failure and run them again. Report the exact commands and results.
- **One real smoke test:** use the finished result once for real, as its user would, and show the actual output, with secrets and personal data removed. Use a local or test environment. Anything that touches live data, sends messages or costs money needs approval.
- **Pre-mortem check, for larger tasks:** before review, name the part of the change most likely to fail. Add a test proving that it handles the failure cleanly. If it can't be tested automatically, say why and how you checked it.

## 6. Open a pull request

- Record the goal, the changes, the checks with their results, and anything not tested. After opening it, wait for GitHub's checks to finish before reporting their result. If they're still running, say so. Say there are none only if the repository has no checks set up.
- Get the review the repository's `AGENTS.md` asks for, using `review-prompt.md` beside this file. Check each finding against the files and report it to Raimis before acting on it.
- **Independent check, for larger or high-risk changes:** before asking Raimis to release, have a fresh, read-only session check the change without the builder's reasoning. Use another model where possible. If it's the same model, say so: it doesn't count as a review by another model.

## 7. Release, only with approval

- Ask Raimis before merging, deploying, publishing or writing to production data. List every open review finding in that question, or say that no review ran, and say how to undo the release.
- After a release, check the changed part live and record the result in the pull request.

## 8. Finish

- **Finish the job:** don't leave wiring, error handling or edge cases inside the agreed scope for Raimis to do or for later. Hand him only approvals and steps an agent can't or mustn't do, such as entering passwords, and say exactly what they are.
- **Claim only what the evidence shows:** never call your own work "production-ready" or "10/10", or say "everything works" or "all edge cases handled". Say what was tested and what wasn't.
- **Next weakest link, for larger tasks:** end the report with the single most fragile part of the work and the exact test or refactor that would make it noticeably stronger. Raimis decides whether to do it. After a release, it goes on the list below. Anything needed to meet the agreed scope belongs in this task instead.
- **Know when to stop:** after a release, propose another fix only for a security or data problem, or a wrong result that is likely to affect visitors, users or customers. Put everything else on one list for later, in the project's handover note.
