# TODO

## AUR Publication (Blocked — External)

- [ ] **Publish `yanm-bin` and `yanm-git` to the AUR**
  - **Blocker**: `https://aur.archlinux.org/register` currently has new account registration temporarily closed (`HTTP 503`). Monitor [`aur-general`](https://lists.archlinux.org/mailman3/lists/aur-general.lists.archlinux.org/) and the [Arch news feed](https://archlinux.org/news/) for reopening.
  - **Steps once registration reopens**:
    1. Create an AUR account and paste `~/.ssh/aur.pub` into **SSH Public Key** at `https://aur.archlinux.org/account/`.
    2. Verify SSH authentication:
       ```bash
       ssh -T aur@aur.archlinux.org
       ```
    3. Initialize and push both AUR repositories (`packaging/aur/yanm-bin/` and `packaging/aur/yanm-git/` already contain ready-to-push `PKGBUILD` and `.SRCINFO` files with `v0.1.0` SHA256 checksums pinned):
       ```bash
       # yanm-bin
       git clone ssh://aur@aur.archlinux.org/yanm-bin.git /tmp/aur-yanm-bin
       cp packaging/aur/yanm-bin/{PKGBUILD,.SRCINFO} /tmp/aur-yanm-bin/
       git -C /tmp/aur-yanm-bin add PKGBUILD .SRCINFO
       git -C /tmp/aur-yanm-bin commit -m "Initial upload: yanm-bin 0.1.0-1"
       git -C /tmp/aur-yanm-bin push -u origin master

       # yanm-git
       git clone ssh://aur@aur.archlinux.org/yanm-git.git /tmp/aur-yanm-git
       cp packaging/aur/yanm-git/{PKGBUILD,.SRCINFO} /tmp/aur-yanm-git/
       git -C /tmp/aur-yanm-git add PKGBUILD .SRCINFO
       git -C /tmp/aur-yanm-git commit -m "Initial upload: yanm-git 0.1.0-1"
       git -C /tmp/aur-yanm-git push -u origin master
       ```
    4. Update [README.md](README.md) to remove the pending AUR note once both packages are live.

## Packaging & Distribution Follow-ups

- [ ] Verify `packaging/aur/yanm-git/PKGBUILD` end-to-end with `makepkg -f` in a clean temp directory.
- [ ] Optional: add `[package.metadata.binstall]` to [Cargo.toml](Cargo.toml) to support `cargo binstall yanm` from GitHub Releases.
