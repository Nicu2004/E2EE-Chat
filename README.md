# E2EE Chat

A small Java command-line chat application that demonstrates end-to-end encrypted messaging. Each client establishes encrypted sessions with other clients using the Noise `XX_25519_AESGCM_SHA256` handshake. The relay forwards handshakes and encrypted messages; it does not decrypt chat content. Ed25519-signed identity certificates are used to verify client identities.

## Requirements

- Windows with PowerShell
- JDK 17 or newer (the example below uses OpenJDK 21)
- The `noise-java` 1.2 dependency in the current user's Maven repository at `%USERPROFILE%\.m2\repository\com\github\auties00\noise-java\1.2\noise-java-1.2.jar`

The PowerShell build script compiles the Java sources on startup when needed. It expects the dependency jar at the path above.

## Run locally

Open **three PowerShell terminals**. In each terminal, change to the project directory and set `JAVA_HOME` and `Path`:

```powershell
Set-Location '<path-to-cloned-repository>\CHAT_e2ee'
$env:JAVA_HOME = '<path-to-JDK-21>'
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
```

Run the following command in each terminal:

**Terminal 1 — start the relay server**

```powershell
.\chat.ps1 server
```

**Terminal 2 — start the first client (Ana)**

```powershell
.\chat.ps1 run ana
```

**Terminal 3 — start the second client (Dan)**

```powershell
.\chat.ps1 run dan
```

The first client run initializes the local identity authority if one does not already exist and issues Ana's identity certificate. The second run issues Dan's certificate from the same authority. Identity files are stored under `%USERPROFILE%\.chat_tofu`; keep the authority's private key safe and do not delete or replace it once identities have been issued.

Use `.\chat.ps1 run <name>` to start a client, replacing `<name>` with the client's chosen name, such as `ana` or `dan`.

## Run with Docker

Open PowerShell, change to the Java project directory, and set `JAVA_HOME` and `Path`:

```powershell
Set-Location '.\CHAT_e2ee'
$env:JAVA_HOME = '<path-to-JDK-21>'
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
```

Build and start the relay and clients:

```powershell
docker compose build
docker compose up -d
```

Open each Docker client in a separate terminal:

**Terminal 1 — Ana**

```powershell
docker attach chat-ana
```

**Terminal 2 — Dan**

```powershell
docker attach chat-dan
```

**Terminal 3 — relay logs**

```powershell
docker compose logs -f relay
```

## Using the chat

After a client starts, its terminal becomes that client's chat prompt. Type a command or message there and press **Enter**. Keep the server running in Terminal 1 while clients are chatting.

### Private messages

Use `/msg` followed by the other client's name and the message:

```text
/msg dan Hi Dan, this is a private message.
```

In this example, type the command in Ana's terminal to send a message to Dan. In Dan's terminal, use `/msg ana Hi Ana!` to reply. The names must match the names used to start those clients. Private messages do not require joining a group.

### Group messages

Both clients must join the same group before they can exchange group messages. In Ana's terminal, enter:

```text
/join team
```

Then enter the same command in Dan's terminal:

```text
/join team
```

Once joined, type a message without a command prefix in either terminal:

```text
Hello everyone!
```

The message is sent to the other connected members of the currently selected group. `/join <group name>` selects that group for messages typed normally. Joining a group with no other connected members will not deliver messages to anyone.

### Leave or close a chat

- `/leave team` leaves that group. If it was the currently selected group, you will need to join a group again before sending ordinary (non-command) messages.
- `/quit` closes that client cleanly. The server and other clients continue running.
- `Ctrl+C` can also stop a client or the server; use it in the appropriate terminal.

Client and group names may contain letters, numbers, and underscores, up to 32 characters. Commands are entered in the client terminal, not the server terminal.

## Project structure

The Git repository contains the Java project in the `CHAT_e2ee/` subdirectory:

```text
E2EE-Chat/
|-- README.md
|-- .github/
|   `-- workflows/                 # GitHub Actions and code-quality workflows
`-- CHAT_e2ee/                     # Java application root; run its scripts here
    |-- chat.ps1                  # Starts the relay or a client
    |-- build.ps1                 # Compiles main Java sources when needed
    |-- pom.xml                   # Maven coordinates, dependency, Java and test config
    |-- evidence/
    |   `-- relay.log             # Saved relay output/evidence
    |-- src/
    |   |-- main/java/org/example/
    |   |   |-- App.java                  # Command dispatcher and application entry point
    |   |   |-- ChatClient.java           # Client connection, commands, sessions and messages
    |   |   |-- RelayServer.java          # TCP relay, client registration, groups and queues
    |   |   |-- Identity.java             # Client identity/key support
    |   |   |-- IdentityAuthority.java    # Creates authority keys and issues identity certificates
    |   |   `-- IdentityCertificate.java # Certificate encoding, signing and verification
    |   `-- test/java/org/example/
    |       |-- AppTest.java
    |       |-- ChatClientTest.java
    |       |-- IdentityTest.java
    |       |-- IdentityAuthorityTest.java
    |       |-- IdentityCertificateTest.java
    |       |-- RelayServerTest.java
    |       `-- RelayServerTestSupport.java
    |-- target/                    # Generated build output; recreated by build tools
    `-- .idea/                     # IntelliJ IDEA project settings
```

### Main components

- **`App.java`** selects the requested operation: start the relay, start a client, initialize the identity authority, or issue a certificate.
- **`ChatClient.java`** connects a named user to the relay, reads terminal input, handles `/msg`, `/join`, `/leave`, and `/quit`, and encrypts/decrypts messages. Peer sessions are established with the Noise protocol and use AES-GCM transport encryption.
- **`RelayServer.java`** accepts client connections and forwards handshake and encrypted-message packets. It also tracks group membership and queues eligible offline messages. It is not responsible for decrypting normal chat messages.
- **`IdentityAuthority.java` and `IdentityCertificate.java`** create an Ed25519 signing authority and issue/verify certificates that bind a client name to its public Noise identity key.
- **`Identity.java`** contains identity-related key support used by the application.
- **`build.ps1`** locates the Java sources and Noise dependency, then invokes `javac --release 17` if the compiled application is missing or out of date.
- **`chat.ps1`** is the user-facing PowerShell entry point. `server` starts the relay; `run <name>` ensures the authority and that client's certificate exist, then starts the client.
- **`pom.xml`** describes the Maven project, Java release, Noise dependency, and JUnit test setup.
- **`src/test/`** contains tests for the entry point, client, relay, identity keys, and certificates. `RelayServerTestSupport.java` provides test helpers.
- **`target/`** contains generated classes, jars, and test reports. It is build output, not source code.

## Security notes

The relay can see client names, connection metadata, and encrypted packet sizes, but not the plaintext of successfully encrypted chat messages. The authority private key is trusted to certify identities; protect it and distribute the authority's public key and certificates through a trusted channel when setting up clients on different machines. This project is a demonstration and should not be treated as a security-audited messaging product.
