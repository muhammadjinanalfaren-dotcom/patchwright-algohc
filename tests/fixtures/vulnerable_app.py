import os
import subprocess
import sqlite3
import yaml
import pickle

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def get_user(conn, name):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return conn.execute(query)


def find(conn, name, age):
    return conn.execute(f"SELECT * FROM t WHERE n = '{name}' AND a = {age}")


def search(conn, term):
    return conn.execute("SELECT * FROM t WHERE n LIKE '%" + term + "%'")


def ls(path):
    subprocess.run(f"ls -la {path}", shell=True)


def ping(host):
    os.system("ping -c 1 " + host)


def cfg(text):
    return yaml.load(text)


def load(blob):
    return pickle.loads(blob)
