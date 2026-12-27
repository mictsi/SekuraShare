# User flow diagrams

## Secure share flow

```mermaid
flowchart TD
    S1["1. User signs in"] --> S2["2. User creates a secure share"]
    S2 --> S3["3. App generates a secure link and access code"]
    S3 --> S4["Sender shares the invitation, code and any extra password separately"]
    S4 --> S5["Recipient opens the link over HTTPS"]
    S5 --> S6{"Browser ready?"}
    S6 -->|No| S7["Try a supported browser. The share remains available"]
    S6 -->|Yes| S8["Server verifies identity, code, expiry and availability"]
    S8 -->|Approved| S9["Server releases once and clears the secret and code hash"]
    S9 --> S10{"Browser encryption enabled?"}
    S10 -->|Yes| S11["Enter the extra password on this page"]
    S10 -->|No| S12["Save the secret before closing"]
    S11 --> S12
    S12 --> S13["Optionally remove remaining details within ten minutes"]
```

## Information request flow

```mermaid
flowchart TD
    R1["1. User signs in"] --> R2["2. User creates an information request"]
    R2 --> R3["3. App generates a secure link and 15-character access code"]
    R3 --> R4["4. User sends partner, link, and expiration by email"]
    R4 --> R4A["5. User sends access code by SMS"]
    R4A --> R5["6. Partner opens link (/r/{token})"]
    R5 --> R6["7. Partner enters email and access code (or Entra ID + code)"]
    R6 --> R7{"8. Already submitted?"}
    R7 -->|Yes| R8["9. Partner updates the existing response"]
    R7 -->|No| R9["10. Partner enters the requested information"]
    R8 --> R10["11. App saves the response (server- or browser-encrypted)"]
    R9 --> R10
    R10 --> R11["New version enters Needs review"]
    R11 --> R12["Requester marks this version reviewed"]
    R12 -->|Partner revises before expiry| R10
    R12 --> R13["Access ends at expiry or revocation"]
```

## Local sign-in with second factor

```mermaid
flowchart TD
    L1["1. User submits username and password"] --> L2{"2. Credentials valid?"}
    L2 -->|No| L3["3. Record failure; throttle after repeated attempts"]
    L2 -->|Yes| L4{"4. Second factor available or required?"}
    L4 -->|No| L9["5. Signed in"]
    L4 -->|TOTP only| L5["6. Enter authenticator code"]
    L4 -->|Passkey only| L6["7. Complete passkey (WebAuthn)"]
    L4 -->|Both| L7["8. Choose TOTP or passkey"]
    L4 -->|None registered yet| L8["9. Enroll a second factor (chooser)"]
    L5 --> L9
    L6 --> L9
    L7 --> L5
    L7 --> L6
    L8 --> L9
```
