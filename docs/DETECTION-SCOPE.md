# Detection Scope

ZEIYAN aims for broad defensive coverage, but detection is limited to data the app is authorized and technically able to access.

| Area | Planned checks | Important limitation |
|---|---|---|
| Apps | Available package metadata, known indicators, risky app configuration | Android package visibility is restricted; no private app-data inspection |
| Permissions | Dangerous permissions and accessible special-access settings | Some settings require user navigation or are not queryable |
| Malware indicators | Known hashes, package/domain indicators, vetted threat feeds | Unknown or modified threats may evade indicator matching |
| Behavior | Approved system signals and user-submitted observations | No unrestricted process or keystroke monitoring |
| Network | Explicit URL checks and permitted network indicators | No covert interception or decryption of private traffic |
| System | OS version, patch level, selected security settings | Patch availability and device support vary by manufacturer |
| Files | User-selected files and app-accessible locations | No scanning arbitrary private app directories |
| Phishing | URLs the user asks ZEIYAN to inspect | A URL verdict is an indicator-based assessment, not certainty |

## Reporting rules

- Separate confirmed facts from suspicious indicators.
- Show which checks were not available.
- Use confidence levels and explain uncertainty.
- Do not label an app or device infected from a single weak signal.
- Do not promise 100% detection.
