#!/usr/bin/env bash
# Boots the Android emulator once its packages are installed.
#
# Usage: ci-boot-emulator.sh <system image package>
#
# Job kotlin-android-instrumented of .github/workflows/ci.yml runs this in the background,
# while .github/actions/android-sdk installs the emulator and the system image in the
# background too and Gradle builds the APKs. It waits for that install, fails with the
# install's log when it failed, and then becomes the emulator process, so the PID the job
# recorded is the installer's wait first and the emulator afterwards. A dead PID before
# the boot therefore means either one failed, and this script's output says which.
#
# The install bounds each download attempt and their number, and the step that waits for
# the boot has its own limit, so this wait sets none.
set -euo pipefail

image=$1
status="$RUNNER_TEMP/android-sdk-install.status"
until [ -s "$status" ]; do sleep 0.5; done
cat "$RUNNER_TEMP/android-sdk-install.log"
if [ "$(cat "$status")" != 0 ]; then
  echo "::error::the emulator packages were not installed; the installer's log is above"
  exit 1
fi

export ANDROID_AVD_HOME="$HOME/.android/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | avdmanager create avd --force -n test --package "$image"
printf 'hw.cpu.ncore=2\n' >> "$ANDROID_AVD_HOME/test.avd/config.ini"
exec emulator -port 5554 -avd test -no-window -gpu swiftshader_indirect -noaudio \
  -no-boot-anim -camera-back none -no-snapshot
