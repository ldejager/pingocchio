# Releasing pingocchio

A release is a git tag. The `release` workflow builds the archives, checksums and Homebrew formula and publishes them.

## First publication

1. Create the repository and push. Create it empty: no README, no .gitignore and no license, because all three are already in the tree and a second first commit would refuse the push.

   ```bash
   gh repo create ldejager/pingocchio --public --source . --push
   ```

   Or, for a repository created on the website:

   ```bash
   git remote add origin git@github.com:ldejager/pingocchio.git
   ```

   ```bash
   git push -u origin main
   ```

   Success: the `ci` workflow goes green on macOS and Linux, and every commit shows as Verified.

2. Set the description and topics, so the project is findable.

   ```bash
   gh repo edit ldejager/pingocchio --description "Ping says your line is fine. Ping lies. Measures every layer of a home internet connection and keeps the evidence." --homepage https://ldejager.github.io/pingocchio/ --add-topic networking,monitoring,isp,packet-capture,dns,golang,self-hosted
   ```

3. Turn on the website: Settings, Pages, deploy from branch `main`, folder `/docs`.

   Success: https://ldejager.github.io/pingocchio/ shows the landing page within a few minutes.

4. Upload `docs/assets/social.png` under Settings, General, Social preview.

## Each release

1. Run the checks locally.

   ```bash
   make test && make dist VERSION=v0.1.0
   ```

   Success: five archives and `checksums.txt` in `dist/`. If a build fails, fix it before tagging; a tag with a failed workflow leaves a release without files.

2. Tag and push.

   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   ```

   Success: the `release` workflow finishes and the release page lists five archives, `checksums.txt` and `pingocchio.rb`.

3. Verify the install script on a machine that has never had pingocchio.

   ```bash
   curl -fsSL https://raw.githubusercontent.com/ldejager/pingocchio/main/install.sh | sh && ~/.local/bin/pingocchio version
   ```

   Success: it prints `pingocchio v0.1.0`. A checksum mismatch means the archives were replaced after `checksums.txt` was written; delete the release and tag again.

## Homebrew

Homebrew needs a tap repository. Create `ldejager/homebrew-tap` once, then after each release copy `pingocchio.rb` from the release page into its `Formula/` folder and push.

Success: `brew install ldejager/tap/pingocchio` installs the new version. Add that line to the README once the tap exists.

## macOS downloads

The binaries are not signed with an Apple Developer ID. The install script and Homebrew are unaffected, because neither sets the quarantine flag. A binary downloaded through a browser is blocked by Gatekeeper until the user clears the flag:

```bash
xattr -d com.apple.quarantine pingocchio
```

Signing and notarising would remove that step. It needs a paid Apple Developer account and is not set up.

## After changing dependencies

```bash
make notices
```

This regenerates `THIRD_PARTY_NOTICES.md`, which is embedded in the binary. Commit the result.
