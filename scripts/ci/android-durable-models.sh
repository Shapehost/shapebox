#!/usr/bin/env bash
set -euo pipefail

export JAVA_HOME="$JAVA_HOME_17_X64"
export PATH="$JAVA_HOME/bin:$PATH"
javac -version
kotlinc -version
platform="$ANDROID_HOME/platforms/android-34/android.jar"
test -s "$platform"
work=$(mktemp -d "$RUNNER_TEMP/durable.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/java" "$work/jni" "$work/kotlin"

jni=fixtures/android-jni-durable
kt=fixtures/android-kotlin-durable
jsrc="$jni/src/com/agentscloud/jnidurable"
ksrc="$kt/src/com/agentscloud/kotlindurable"
javac -d "$work/java" "$jsrc/DurableModel.java" "$jni/tests/DurableModelProbe.java" "$jni/tests/DurableModelTest.java"
java -cp "$work/java" DurableModelTest | tee "$work/java.log"
grep -Fxq 'DurableModel decode, golden vectors and bounds PASS' "$work/java.log"
kotlinc "$ksrc/DurableRecord.kt" "$kt/tests/DurableRecordTest.kt" -include-runtime -d "$work/models.jar"
java -cp "$work/models.jar" DurableRecordTestKt | tee "$work/kotlin.log"
grep -Fxq 'DurableRecord golden vectors, states and bounds PASS' "$work/kotlin.log"

# Compile Android call sites separately from the desktop JVM tests.
javac -source 8 -target 8 -bootclasspath "$platform" -d "$work/jni" "$jsrc"/*.java
kotlinc -no-jdk -no-reflect -jvm-target 1.8 -classpath "$platform" "$ksrc"/*.kt -d "$work/kotlin"
test -s "$work/jni/com/agentscloud/jnidurable/MainActivity.class"
test -s "$work/kotlin/com/agentscloud/kotlindurable/MainActivity.class"

# Load the host library in separate JVMs for the initial write and reopen.
TMPDIR="$work" timeout 60s sh scripts/lab/check_android_jni_store.sh | tee "$work/native.log"
grep -Fxq 'Host JNI reopen, copy isolation and invalid records PASS' "$work/native.log"
