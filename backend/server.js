const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const pool = require("./db");

const app = express();

app.use(cors());
app.use(express.json());

app.get("/", (req, res) => {
    res.send("API funcionando");
});

app.get("/usuarios", async (req, res) => {

    try {

        const usuarios = await pool.query(
            "SELECT * FROM users"
        );

        res.json(usuarios.rows);

    } catch (erro) {

        console.log(erro);

        res.status(500).json({
            mensagem: erro.message
        });

    }

});

app.post("/register", async (req, res) => {

    try {

        const { nome, email, senha } = req.body;

        const usuarioExistente = await pool.query(
            "SELECT * FROM users WHERE email = $1",
            [email]
        );

        if (usuarioExistente.rows.length > 0) {
            return res.status(400).json({
                mensagem: "E-mail já cadastrado"
            });
        }

        const senhaHash = await bcrypt.hash(senha, 10);

        await pool.query(
            "INSERT INTO users (nome, email, senha) VALUES ($1, $2, $3)",
            [nome, email, senhaHash]
        );

        res.status(201).json({
            mensagem: "Usuário criado com sucesso"
        });

    } catch (erro) {

        console.log(erro);

        res.status(500).json({
            mensagem: erro.message
        });

    }

});

app.post("/login", async (req, res) => {

    try {

        const { email, senha } = req.body;

        const resultado = await pool.query(
            "SELECT * FROM users WHERE email = $1",
            [email]
        );

        if (resultado.rows.length === 0) {
            return res.status(401).json({
                mensagem: "Usuário não encontrado"
            });
        }

        const usuario = resultado.rows[0];

        const senhaValida = await bcrypt.compare(
            senha,
            usuario.senha
        );

        if (!senhaValida) {
            return res.status(401).json({
                mensagem: "Senha incorreta"
            });
        }

        const token = jwt.sign(
            {
                id: usuario.id,
                email: usuario.email
            },
            "segredo_super_secreto",
            {
                expiresIn: "1d"
            }
        );

        res.json({
            mensagem: "Login realizado com sucesso",
            token: token
        });

    } catch (erro) {

        console.log(erro);

        res.status(500).json({
            mensagem: erro.message
        });

    }

});

function autenticarToken(req, res, next) {

    const authHeader = req.headers.authorization;

    if (!authHeader) {

        return res.status(401).json({
            mensagem: "Token não enviado"
        });

    }

    const token = authHeader.split(" ")[1];

    try {

        const usuario = jwt.verify(
            token,
            "segredo_super_secreto"
        );

        req.usuario = usuario;

        next();

    } catch (erro) {

        return res.status(403).json({
            mensagem: "Token inválido"
        });

    }

}

app.get("/perfil", autenticarToken, (req, res) => {

    res.json({
        mensagem: "Rota protegida acessada",
        usuario: req.usuario
    });

});

app.get("/perfil", autenticarToken, (req, res) => {

    res.json({
        mensagem: "Rota protegida acessada",
        usuario: req.usuario
    });

});

const PORT = process.env.PORT || 3001;

app.listen(PORT, () => {
    console.log(`Servidor rodando na porta ${PORT}`);
});
