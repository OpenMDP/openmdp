# Pinned versions

Looked up on 2026-12-05.

## Pins

| What | Pinned | Source (read 2026-12-05) |
| --- | --- | --- |
| Expo SDK | **58** (`expo` 58.1.1, published 2026-12-02) | npm registry, `expo` dist-tag `latest` = 58.1.1 (`next` = 58.0.11, canary 59). |
| React Native | **0.88.1** (published 2026-10-27) | `expo@58.1.1/bundledNativeModules.json`: `"react-native": "0.88.1"`; also RN's npm `latest`. |
| React | **19.3.0**, react-dom **19.3.0** | Same file. react-dom is a direct, exact dependency: `expo` and `@expo/cli` take it as a peer, and without a direct pin npm resolved react-dom 19.3.1, which conflicts with react 19.3.0. |
| Other Expo packages | exact versions in `package.json` (expo-dev-client 58.0.22, expo-status-bar 58.0.5, react-native-screens 4.30.1, react-native-safe-area-context 5.11.1) | Chosen by `npx expo install`, then pinned exactly. `package-lock.json` pins the rest. |
| Navigation | `@react-navigation/native` 7.5.2, `@react-navigation/native-stack` 7.21.1 | npm `latest`, 2026-12-05. **Not expo-router**: expo-router 58 brings react-native-reanimated and react-native-worklets, whose native build output was about 1.8 GB of the 2.6 GB a debug build wrote. A single explicit stack is also easier to read for developers. |
| TypeScript | 6.0.3 | Expo 58 `blank-typescript` template. |
| ESLint | 9.39.4 with eslint-config-expo 58.0.4 (flat config) | `npx expo lint`; eslint-config-expo 58 targets ESLint 9. |
| uniffi-bindgen-react-native | **0.31.0-8** (published 2026-11-24) | npm `uniffi-bindgen-react-native` dist-tag `latest`; matching runtime packages `@ubjs/react-native` 0.31.0-8 and `@ubjs/core` 0.31.0-8. |
| `uniffi` crate | **=0.31.2** (with it `uniffi_bindgen`/`uniffi_core`/`uniffi_meta` 0.31.2) | ubrn 0.31.0-8's `Cargo.toml` requires `uniffi = "=0.31"`, and its `Cargo.lock` at tag `0.31.0-8` resolves 0.31.2. ubrn's version scheme: `MAJOR.MINOR` follows uniffi-rs (`docs/src/contributing/cutting-a-release.md`). **Do not take crates.io's latest uniffi (0.33.0, 2026-11-25): ubrn does not support it.** |
| Android NDK | **27.1.12297006** | RN 0.88.1 `packages/react-native/gradle/libs.versions.toml` (`ndkVersion`), and Expo 58's default in `expo-modules-autolinking` `ExpoRootProjectPlugin.kt`. Set `ANDROID_NDK_HOME` to it for cargo-ndk. |
| Android SDK | compileSdk **37** (`platforms;android-37.0`), targetSdk 36, minSdk 24, build-tools **37.0.0** | Same two files. |
| Gradle / AGP | Gradle 9.4.1 (Expo 58 template wrapper), AGP 9.2.1 (RN 0.88.1) | Generated `android/gradle/wrapper/gradle-wrapper.properties`; RN `libs.versions.toml`. Needs JDK 17+ (JDK 17.0.16 in use). |
| Node.js | 22.19.0 in use | Expo 58 requires `^22.13.0 \|\| ^24.3.0 \|\| ^26.0.0 \|\| >=27`; RN 0.88 requires `^22.13.0 \|\| ^24.3.0 \|\| >=26`. |
| Rust | 1.96.0 in use; targets `aarch64-linux-android`, `x86_64-linux-android`; cargo-ndk 4.1.2 | ubrn's repo builds itself with 1.97.1 (its `rust-toolchain.toml`); that file applies only inside the ubrn package, not to `ref/mdp-ffi`. Watch for an MSRV above 1.96 in uniffi 0.31.2's dependencies. |
| New Architecture | on (`newArchEnabled=true`, Fabric confirmed in logcat: `"fabric":true`) | RN 0.82 and later have no legacy architecture. |
