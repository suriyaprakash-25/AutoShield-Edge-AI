"""Interactive SSH transfer helper; password stays in process memory only."""
import getpass
import json
import sys

import paramiko


def main():
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(sys.argv[1], username=sys.argv[2], password=getpass.getpass(),
                   look_for_keys=False, allow_agent=False, timeout=20)
    print('CONNECTED', flush=True)
    for line in sys.stdin:
        try:
            request = json.loads(line)
            if request['op'] == 'close':
                break
            if request['op'] in ('put', 'get'):
                with client.open_sftp() as sftp:
                    if request['op'] == 'put':
                        sftp.put(request['local'], request['remote'])
                    else:
                        sftp.get(request['remote'], request['local'])
                print('TRANSFER_OK', flush=True)
            else:
                _, stdout, stderr = client.exec_command(request['command'])
                print(stdout.read().decode(), flush=True)
                print(stderr.read().decode(), flush=True)
                print('EXIT', stdout.channel.recv_exit_status(), flush=True)
        except Exception as exc:
            print(type(exc).__name__, str(exc), flush=True)
    client.close()


if __name__ == '__main__':
    main()
