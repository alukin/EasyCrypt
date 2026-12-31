# Publishing the EasyCrypt libraries

Only these artifacts are released to Maven Central:

- `ua.cn.al:easycrypt`
- `ua.cn.al:easycrypt-identity`
- `ua.cn.al:easycrypt-parent` (the parent POM required to consume the two libraries)

The CLI and example modules remain in this repository and are not part of the release. The `central-release` Maven profile excludes them as a safeguard. A normal Maven build does not activate the publishing profile.

## One-time setup

1. **Manual step pending:** Register and verify the `ua.cn.al` namespace in the [Central Portal](https://central.sonatype.com/). This group ID corresponds to the `al.cn.ua` domain; use the verification method offered by the Portal for a namespace you control.
2. Configure and unlock the release GPG key for Maven artifact signing. Keep the private key outside this repository. Ensure its public key is available from a keyserver supported by Central.
3. If using the publisher API, configure a Central Portal user token in Maven `settings.xml` under server ID `central`:

   ```xml
   <settings>
     <servers>
       <server>
         <id>central</id>
         <username>PORTAL_TOKEN_USERNAME</username>
         <password>PORTAL_TOKEN_PASSWORD</password>
       </server>
     </servers>
   </settings>
   ```

Keep Central credentials outside the repository. A local bundle requires a signing key. Uploading a bundle manually uses your Central Portal session.

## Build and inspect a release bundle

Select the `central-release` profile and enable staging to sign the three release artifacts and build a local bundle. The separate `central.skipUpload` setting defaults to `true` and keeps this command local. Maven Central credentials are optional for this step.

```sh
./mvnw -Pcentral-release -Dcentral.skipPublishing=false -pl easycrypt,easycrypt-identity -am clean deploy
```

Inspect `target/central-publishing/central-bundle.zip` at the repository root. It contains the parent POM, both library POMs, binary/source/Javadoc JARs for both libraries, and detached signatures and checksums. The archive is scoped to the three release artifacts listed above.

After confirming the release signatures and verifying the namespace, upload the ZIP through the Central Portal and publish the validated deployment there. Check that the selected version is available before uploading. Published releases are immutable.
