# Zero 27 specification

Version 0.1, draft. Not reviewed.

The words "must" and "must not" are requirements. Everything else is explanation.

## 1. Roles

- **ECU.** The UDS server. Holds one key, `K_ecu`.
- **Tester.** The UDS client. Holds no secret.
- **Backend.** Holds `K_master` inside an HSM. Answers seeds for authorised testers.

## 2. Keys

```
K_ecu = HKDF-SHA256(ikm = K_master, salt = "zero27-v1", info = ECU_ID, length = 32)
```

- `K_master` is 32 random bytes. It must never leave the backend HSM.
- `ECU_ID` is a unique, fixed identifier of the ECU, for example its serial number.
- `K_ecu` must be unique per ECU.
- `K_ecu` is injected at production. The ECU must store it where application code and debug ports can't read it.
- The backend stores no per-ECU key. It derives `K_ecu` on demand.

## 3. Message flow

Everything rides inside service 0x27.

1. Tester sends requestSeed for a security level.
2. ECU answers with `seed`.
3. Tester sends `ECU_ID`, `level`, `seed` and its own `tester_id` to the backend.
4. Backend checks that this tester is allowed this level on this ECU. If yes, it returns `mac`.
5. Tester sends sendKey with `tester_id || mac`.
6. ECU recomputes `mac` and compares. On a match it unlocks the level.

## 4. Seed

- 16 bytes from a hardware random source.
- The ECU must generate a new seed for every requestSeed.
- A seed is valid for one sendKey only.
- A seed must expire after a timeout, on reset and on any session change.

## 5. Key calculation

```
mac = HMAC-SHA256(K_ecu, "zero27" || 0x01 || level || seed || tester_id)
```

- `0x01` is the protocol version.
- `level` is one byte, the requestSeed sub-function.
- `tester_id` is 8 bytes, assigned by the backend.
- `mac` is the full 32 bytes. It must not be truncated.

sendKey data is `tester_id || mac`, 40 bytes.

## 6. Verification in the ECU

- The ECU must increment the failed-attempt counter in non-volatile memory before it compares.
- The ECU must clear that increment only after a successful compare.
- The compare must run in constant time.
- The compare result must be checked twice, with the second check independent of the first.
- After 3 failed attempts the ECU must enforce a delay before the next requestSeed.
- The delay must also apply after a reset or power cycle.
- A reset between requestSeed and sendKey must leave the ECU locked.
- The ECU should log `tester_id` for every successful unlock.
- A new requestSeed must drop any earlier seed and any earlier unlock.

The reference module uses a 5 second seed timeout and a 10 second delay. These numbers are defaults, not requirements.

## 7. Backend

- The backend must authenticate the tester and its user before it answers.
- The backend must be able to revoke a `tester_id`. A revoked tester gets no `mac`.
- The backend must log every request.
- HMAC and HKDF with `K_master` must run inside the HSM.

## 8. Out of scope for v0.1

- Offline workshops. This needs a time-limited token design.
- Encryption of diagnostic traffic.
- Key rotation for `K_ecu` in the field.
- Bidirectional authentication. The tester does not verify the ECU.

## 9. Open points to verify

- Limits on seed and key length in ISO 14229-1. Not checked against the standard text.
- Behaviour when a level is already unlocked. Check ISO 14229-1 before implementing.
- 40 bytes of sendKey data needs multi-frame transport on classic CAN.
- Overlap with existing patents. Not checked.
- Why not service 0x29 in challenge-response mode on the target ECU. Answer per project.
