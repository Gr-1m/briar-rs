# Android adapter

`briar-adapter` is an Android library module that consumes the UniFFI-generated
Kotlin bindings from `briar-ffi`. It owns the client event subscription and
exposes `StateFlow` / `SharedFlow` surfaces; it contains no Activity or Service.

## Build prerequisites

- Android SDK (compileSdk 35, minSdk 21)
- Android Gradle Plugin + Kotlin Android plugin
- JNA AAR for Android

## Generate bindings and native library

```bash
cargo build -p briar-ffi
cargo run -p briar-ffi --bin uniffi-bindgen -- \
  generate --library target/debug/libbriar_ffi.so \
  --language kotlin --out-dir target/uniffi-kotlin

mkdir -p platforms/android/briar-adapter/src/main/kotlin/uniffi/briar_ffi
cp target/uniffi-kotlin/uniffi/briar_ffi/briar_ffi.kt \
   platforms/android/briar-adapter/src/main/kotlin/uniffi/briar_ffi/

# Place libbriar_ffi.so in src/main/jniLibs/<abi>/ (arm64-v8a, x86_64, ...).
```

## Verified build

The adapter builds as a standalone Gradle project from `platforms/android`:

```bash
export JAVA_HOME=/path/to/jdk17
export ANDROID_HOME=/path/to/android-sdk
cd platforms/android
/path/to/gradle-8.10.2/bin/gradle --no-daemon :briar-adapter:assembleDebug
/path/to/gradle-8.10.2/bin/gradle --no-daemon :briar-adapter:testDebugUnitTest
```

Verified locally with AGP 8.7.3, Kotlin 2.0.21, Gradle 8.10.2, JDK 17,
compileSdk 35, build-tools 35.0.0. The generated bindings are checked in under
`briar-adapter/src/main/kotlin/uniffi/briar_ffi/`, so the module compiles
without a separate `uniffi-bindgen` step. `local.properties` and Gradle build
directories are ignored.
