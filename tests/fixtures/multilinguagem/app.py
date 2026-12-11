# Projeto vulnerável de propósito, usado só pelos testes das regras do Opengrep.
import hashlib, os, pickle, subprocess, sqlite3
import requests, yaml, jwt
from flask import Flask, request, render_template_string

app = Flask(__name__)
DEBUG = True


@app.route("/busca")
def busca():
    cur = sqlite3.connect("db").cursor()
    termo = request.args.get("q")
    cur.execute(f"SELECT * FROM produtos WHERE nome = '{termo}'")
    cur.execute("SELECT * FROM produtos WHERE id = ?", (termo,))        # seguro
    os.system("ping " + termo)
    subprocess.run(termo, shell=True)
    subprocess.run(["ls", "-l"])                                          # seguro
    eval(termo)
    pickle.loads(request.data)
    yaml.load(request.data)
    yaml.safe_load(request.data)                                          # seguro
    requests.get("https://api.exemplo.com", verify=False)
    jwt.decode(termo, options={"verify_signature": False})
    hashlib.md5(request.form["password"].encode())
    return render_template_string("<p>" + termo + "</p>")


app.run(debug=True)
