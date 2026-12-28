# Contributing to SD-JWT

We love your input! We want to make contributing to this project as easy and transparent as possible, whether it's:

- Reporting a bug
- Discussing the current state of the code
- Submitting a fix
- Proposing new features
- Becoming a maintainer

## We Develop with GitHub

We use GitHub to host code, to track issues and feature requests, as well as accept pull requests.

## We Use [GitHub Flow](https://guides.github.com/introduction/flow/index.html), So All Code Changes Happen Through Pull Requests

Pull requests are the best way to propose changes to the codebase (we use [GitHub Flow](https://guides.github.com/introduction/flow/index.html)). We actively welcome your pull requests:

1. Fork the repo and create your branch from `main`.
2. If you've added code that should be tested, add tests.
3. If you've changed APIs, update the documentation.
4. Ensure the test suite passes.
5. Make sure your code lints.
6. Issue that pull request!

## Any contributions you make will be under the Apache 2.0 Software License

In short, when you submit code changes, your submissions are understood to be under the same [Apache 2.0 License](http://www.apache.org/licenses/) that covers the project. Feel free to contact the maintainers if that's a concern.

## Report bugs using GitHub's [issues](https://github.com/openwallet-foundation-labs/sd-jwt-rust/issues)

We use GitHub issues to track public bugs. Report a bug by opening a new issue it's that easy!

## Write bug reports with detail, background, and sample code

**Great Bug Reports** tend to have:

- A quick summary and/or background
- Steps to reproduce
    - Be specific!
    - Give sample code if you can.
- What you expected would happen
- What actually happens
- Notes (possibly including why you think this might be happening, or stuff you tried that didn't work)

## Releasing

For maintainers. Publishing to crates.io needs an [owner of the crate](https://crates.io/crates/sd-jwt-rs).

1. In a pull request, set the version in `Cargo.toml` and give its section in `CHANGELOG.md` the release date: `## [0.8.0] - 2027-01-15`.
2. Once it is merged, tag that commit on `main` and push the tag:

    ```shell
    git tag v0.8.0 && git push origin v0.8.0
    ```

3. Wait for the [Release workflow](.github/workflows/release.yml). It stops if the tag is not on `main`, if the tag, `Cargo.toml` and `CHANGELOG.md` disagree, or if a test fails. Otherwise it drafts the GitHub release from the changelog.
4. An owner of the crate publishes the tag. A version on crates.io cannot be replaced, only yanked:

    ```shell
    git switch --detach v0.8.0 && cargo publish
    ```

5. Publish the draft on GitHub, so that nobody is told about a version that is not on crates.io yet.
