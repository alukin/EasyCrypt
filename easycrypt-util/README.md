## esycrypt-util

This is utility to generate CSR for X.509 v.3, check certificates, etc

##Compilation

Use JDK 25 LTS with current security updates. From the repository root, run `./mvnw -pl easycrypt-util -am clean verify`.

##Examples

### Help

```
./easycrypt -h
```

### Generate self-signed X.509 certificate using template
```
./easycrypt certreq -t CR_person_template.properties --selfsigned --rqtype personal
```
