# This file is a test fixture. It intentionally contains vulnerabilities
# so that Semgrep can detect them in tests. Do not import this in production code.

import os
import subprocess


# CWE-78: OS command injection
def run_report(filename):
    os.system("cat " + filename)


# CWE-78: subprocess with shell=True
def ping_host(host):
    subprocess.call("ping -c 1 " + host, shell=True)


# CWE-89: SQL injection via string formatting
def get_user(db, username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return db.execute(query)


# CWE-89: SQL injection via concatenation
def delete_record(db, record_id):
    db.execute("DELETE FROM records WHERE id = " + str(record_id))
