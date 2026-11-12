"""远程部署辅助(按需使用):通过 SSH 在部署机上执行命令/传文件。

安全说明:服务器地址与凭据一律从环境变量读取,禁止写进代码或提交仓库。
用法:
    export DEPLOY_HOST=10.x.x.x  DEPLOY_USER=xxx  DEPLOY_PWD=xxx
    python scripts/remote.py "systemctl status unauth-scan"
"""
import os
import sys

import paramiko

HOST = os.environ.get("DEPLOY_HOST", "")
USER = os.environ.get("DEPLOY_USER", "")
PWD = os.environ.get("DEPLOY_PWD", "")


def run(cmd: str, timeout: int = 120):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, 22, username=USER, password=PWD, timeout=10,
              look_for_keys=False, allow_agent=False)
    try:
        _, out, err = c.exec_command(cmd, timeout=timeout)
        print(out.read().decode(errors="replace"))
        e = err.read().decode(errors="replace").strip()
        if e:
            print("[stderr]", e[:400])
    finally:
        c.close()


if __name__ == "__main__":
    if not (HOST and USER and PWD):
        raise SystemExit("请先设置 DEPLOY_HOST / DEPLOY_USER / DEPLOY_PWD 环境变量")
    if sys.argv[1] == "put":
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(HOST, 22, username=USER, password=PWD, timeout=10,
                  look_for_keys=False, allow_agent=False)
        c.open_sftp().put(sys.argv[2], sys.argv[3])
        print("uploaded")
    else:
        run(sys.argv[1])
