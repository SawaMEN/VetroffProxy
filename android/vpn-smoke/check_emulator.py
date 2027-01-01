"""Run the signed diagnostic APK on a new, disposable CI emulator only."""
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PACKAGE = "com.vetroff.vpnsmoke"
MODES = ("h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up",
         "xhttp-packet-up", "h3-connect", "h3-post")
SERIAL = "emulator-5554"


def adb(*args, timeout=20):
    return subprocess.check_output(["adb", "-s", SERIAL, *args], text=True,
                                   timeout=timeout).strip()


def tap_control(package, control, widget="android.widget.Button"):
    deadline = time.monotonic() + 40
    root = None
    scrolled = False
    while time.monotonic() < deadline:
        path = "/data/local/tmp/vetroff-ui.xml"
        adb("shell", "rm", "-f", path)
        if "dumped to" not in adb("shell", "uiautomator", "dump", path):
            time.sleep(1)
            continue
        dump = adb("exec-out", "cat", path)
        start, end = dump.find("<hierarchy"), dump.rfind("</hierarchy>")
        if 0 <= start < end:
            root = ET.fromstring(dump[start:end + len("</hierarchy>")])
            for node in root.iter("node"):
                if (node.get("package") != package or node.get("enabled") != "true"
                        or node.get("class") != widget
                        or control not in (node.get("resource-id"), node.get("content-desc"), node.get("text"))):
                    continue
                x, y, right, bottom = map(int, re.findall(r"\d+", node.get("bounds")))
                adb("shell", "input", "tap", str((x + right) // 2), str((y + bottom) // 2))
                return
            # The two extra settings can move the launch button below the fold.
            if package == PACKAGE and control == "Запустить проверку" and not scrolled:
                for node in root.iter("node"):
                    if node.get("package") == PACKAGE and node.get("scrollable") == "true":
                        left, top, right, bottom = map(int, re.findall(r"\d+", node.get("bounds")))
                        x = str((left + right) // 2)
                        gap = (bottom - top) // 4
                        adb("shell", "input", "swipe", x, str(bottom - gap), x, str(top + gap), "350")
                        scrolled = True
                        break
        time.sleep(1)
    if root is not None:
        print("Visible controls", [(n.get("package"), n.get("resource-id"), n.get("text"))
              for n in root.iter("node") if n.get("clickable") == "true"][:10])
    raise RuntimeError(f"Missing enabled control {control} in {package}")


def verify(log):
    lines = [" ".join(line.split()) for line in log.splitlines()]
    for item in ["TUN OK", *(f"{mode} OK" for mode in MODES), "Успешно 7 из 7."]:
        if lines.count(item) != 1:
            raise RuntimeError(f"Missing or duplicate test result: {item}")


def run(apk):
    adb("wait-for-device", timeout=180)
    for _ in range(120):
        if adb("shell", "getprop", "sys.boot_completed") == "1":
            break
        time.sleep(1)
    else:
        raise RuntimeError("Android did not boot")
    # Check the disposable AVD identity before any UI or package operations.
    if ("1" not in (adb("shell", "getprop", "ro.kernel.qemu"),
                    adb("shell", "getprop", "ro.boot.qemu")) or
            adb("emu", "avd", "name").splitlines()[0] != "vetroff_ci"):
        raise RuntimeError("Not the isolated CI emulator")
    abis = adb("shell", "getprop", "ro.product.cpu.abilist").split(",")
    print("Android ABIs", abis)
    if abis[0] != "x86_64":
        raise RuntimeError("Expected the native x86_64 test emulator")
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    print(adb("install", str(apk), timeout=90))
    adb("logcat", "-c")
    print(adb("shell", "am", "start", "-W", "-n", PACKAGE + "/.Check"))
    # Exercise the picker before asking for VPN consent. The selected QUIC profile
    # is available on every Neqo build, regardless of kernel TCP support.
    tap_control(PACKAGE, "Профиль UDP (QUIC), Авто")
    tap_control(PACKAGE, "CUBIC", "android.widget.TextView")
    tap_control(PACKAGE, "Запустить проверку")
    tap_control("com.android.vpndialogs", "android:id/button1")
    for _ in range(90):
        log = adb("logcat", "-d", "-v", "raw", "VetroffVpnCheck:I", "*:S")
        if "Проверка завершена." in log:
            print(log)
            verify(log)
            return
        if not adb("shell", "pidof", PACKAGE, "||", "true"):
            raise RuntimeError("VPN probe process exited before reporting its results")
        time.sleep(1)
    raise RuntimeError("VPN probe did not finish")


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("Only run on a disposable GitHub runner")
    devices = subprocess.check_output(["adb", "devices"], text=True)
    if SERIAL in devices:
        raise SystemExit("Emulator port already in use")
    emulator = Path(os.environ["ANDROID_HOME"]) / "emulator" / "emulator"
    with (Path(os.environ["RUNNER_TEMP"]) / "vpn-emulator.log").open("w+") as output:
        proc = subprocess.Popen([str(emulator), "-avd", "vetroff_ci", "-port", "5554",
                                 "-accel", "on", "-no-window", "-no-snapshot", "-no-audio",
                                 "-no-boot-anim", "-gpu", "swiftshader", "-memory", "2048",
                                 "-cores", "2"], stdout=output, stderr=subprocess.STDOUT)
        try:
            apk = Path(sys.argv[1]).resolve(strict=True)
            run(apk)
            subprocess.run(["bash", "scripts/test_android_mozilla_device.sh",
                            SERIAL, str(apk.parent), "x86_64"], check=True, timeout=250)
        except Exception:
            output.seek(0)
            print(output.read()[-2500:])
            if proc.poll() is None:
                print(adb("logcat", "-d", "VetroffVpnCheck:I", "AndroidRuntime:E",
                          "GoLog:E", "libc:F", "DEBUG:F", "*:S")[-4500:])
                print(adb("shell", "dumpsys", "window", "windows").split("mCurrentFocus=")[-1][:150])
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    main()
