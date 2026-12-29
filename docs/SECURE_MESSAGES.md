# Secure messages in Node.js

Use `createNodeSecureMessageCrypto()` from
`sos-sdk-node-ts/secure-message-crypto`. The factory composes the shared
runtime-neutral implementation with a Node CSPRNG adapter.

```ts
import { createNodeSecureMessageCrypto } from 'sos-sdk-node-ts/secure-message-crypto';

const secureMessages = createNodeSecureMessageCrypto();
const recipient = await secureMessages.generateRecipientKeyPair(deviceKeyId);

const envelope = await secureMessages.seal({
  plaintext: recordedAudioBytes,
  contentType: 'audio/ogg',
  recipients: [recipient],
});
```

Written messages use the same call after UTF-8 encoding, for example with
`contentType: 'text/plain;charset=utf-8'`. Decrypt the returned bytes only in
an authorized recipient runtime; decode text or play audio after decryption.

`NodeSecureRandomSource` validates the requested size and returns a fresh copy
of `node:crypto.randomBytes(...)`. It does not own keys or perform any other
cryptographic operation. Never replace it with `Math.random`, timestamps,
identifiers or deterministic application data.

Recipient lifecycle and authorization remain separate. A service may rewrap a
CEK to current device/channel keys and remove its temporary recipient entry,
but only after the product has authorized that change. The storage service
persists the opaque envelope and does not need plaintext access.

### Authorized clinical calendar delivery

`projectAuthorizedCalendarDelivery` receives a compact DIDComm message through
a trusted server adapter. Resolve the registered sender, recipient, client,
current signing key and recipient custody before opening it. The delivery
resolver binds each Communication and attachment to a live grant, the exact
verified original content identifier, issuer and version, and the approved
clinical metadata. The projection returns only after rechecking the enrollment,
all delivery grants and message expiry. It exposes the original evidence
references separately from the derived FHIR Bundle.

This profile takes one inline `text/calendar` attachment per Communication.
The caller configures the version-native FHIR calendar builder. Resolve
protected links through the appropriate original-file integration before using
this inline delivery profile. Use a separate authorized index operation when
the recipient intends to file a document. This adapter only projects the
delivery and performs no index write.

The contract suite can exercise both the SDK authorization and the exact
FHIR candidate. Set `SOS_CALENDAR_FHIR_CANDIDATE` to the absolute compiled
entry point extracted from the candidate package and run
`node --test tests/authorized-calendar-delivery.test.mjs` after building this
SDK. Run the affected portal and Gateway acceptance before release.
