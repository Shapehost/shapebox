#!/bin/sh
# Compile the fixture for this host only. No APK, SDK or device is used.
set -eu
: "${JAVA_HOME:?Set JAVA_HOME to a local JDK 17}"
case "$(uname -s)" in
    Darwin) platform=darwin; suffix=dylib; link=-dynamiclib ;;
    Linux) platform=linux; suffix=so; link=-shared ;;
    *) echo "Requires macOS or Linux" >&2; exit 1 ;;
esac
fixture="$(cd "$(dirname "$0")/../../fixtures/android-jni-durable" && pwd)"
src="$fixture/src/com/agentscloud/jnidurable"
work="$(mktemp -d "${TMPDIR:-/tmp}/jni-store.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
"${CC:-cc}" "$link" -fPIC -Wall -Wextra -Werror -I"$JAVA_HOME/include" \
    -I"$JAVA_HOME/include/$platform" "$fixture/jni/durable.c" -o "$work/libjnidurable.$suffix"
"$JAVA_HOME/bin/javac" -d "$work" "$src/Native.java" "$src/DurableModel.java" "$fixture/tests/NativeStoreTest.java"
for phase in write reopen; do
    "$JAVA_HOME/bin/java" -Djava.library.path="$work" -cp "$work" \
        com.agentscloud.jnidurable.NativeStoreTest "$work" "$phase"
done
