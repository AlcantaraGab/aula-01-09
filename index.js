const express = require('express')
const swaggerUi = require('swagger-ui-express')
const swaggerJsdoc = require('swagger-jsdoc')
const swaggerOptions = require('./doc/extend')
const jwt = require('jsonwebtoken')
const bcrypt = require('bcryptjs')

const JWT_SECRET = 'PenaltiFoiPix'

const app = express()
const port = 3000

const specs = swaggerJsdoc(swaggerOptions)

app.use(express.json())

const authenticToken = (req, res, next) => {
    const authHeader = req.headers['authorization']
    const token = authHeader && authHeader.split(' ')[1]

    if (!token) {
        res.station(401).json({"message": "Token obrigatório"})
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({"message": "Token invalido"})
        }
        req.user = user
        next()
    })
}


/**
 * @swagger
 * components:
 *  schemas:
 *      Aluno:
 *          type: object
 *          required:
 *              - id
 *              - ra
 *              - nome
 *          properties:
 *              id:
 *                  type: integer
 *                  description: Identificador unico do aluno
 *              nome:
 *                  type: string
 *                  description: Nome do aluno
 *              ra:
 *                  type: integer
 *                  description: Número da matrícula
 *          example:
 *              id: 1
 *              nome: Fulano
 *              ra: 123    
 */
let alunos = [
    { "id": 1, "ra": 123, "nome": "Fulano" }
]

let usuario = []

/**
 * @swagger
 * /aluno:
 *  get:
 *      summary: Retorna todos os alunos
 *      tags: [Alunos]
 *      responses:
 *          200:
 *              description: Lista de alunos
 *              content:
 *                  application/json:
 *                      schema:
 *                          type: array
 *                          items:
 *                              $ref: '#/components/schemas/Aluno'
 */
app.get("/aluno", authenticToken, (req, res) => {
    res.json(alunos)
})

/**
 * @swagger
 * /aluno:
 *  post:
 *      summary: Cadastros de aluno
 *      tags: [Alunos]
 *      requestBody:
 *          required: true
 *          content:
 *              application/json:
 *                  schema:
 *                      type: object
 *                      properties:
 *                          nome:
 *                              type: string
 *                          ra:
 *                              type: integer
 *      responses:
 *          201:
 *              description: Cadastro de alunos
 *              content:
 *                  application/json:
 *                      schema:
 *                          $ref: '#/components/schemas/Aluno'
 */
app.post("/aluno", authenticToken, (req, res) => {
    const novoAluno = { id: alunos.length + 1, ...req.body }
    alunos.push(novoAluno)
    res.status(201).json(novoAluno)
})

/**
 * @swagger
 * /aluno/{id}:
 *  put:
 *      summary: Atualização de aluno
 *      tags: [Alunos]
 *      parameters:
 *          - in: path
 *            name: id
 *            required: true
 *            schema:
 *              type: integer
 *      requestBody:
 *          required: true
 *          content:
 *              application/json:
 *                  schema:
 *                      type: object
 *                      properties:
 *                          nome:
 *                              type: string
 *                          ra:
 *                              type: integer
 *      responses:
 *          200:
 *              description: Aluno atualizado
 *          404:
 *              description: Cara tem certeza que é esse id?               
 */
app.put("/aluno/:id", (req, res) => {
    const {id} = req.params
    const alunoIndex = alunos.findIndex(a => a.id == id)

    if (alunoIndex > -1) {
        alunos[alunoIndex] = {id: Number(id),...req.body }
        res.json(alunos[alunoIndex])
    } else {
        res.status(404).json({"message": "Cara tem certeza que é esse id?"})
    }
})

/** 
 * @swagger
 * /auth/register:
 *   post:
 *     summary: Registra novo usuário
 *     tags: [Autenticação]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:  
 *           schema:
 *             type: object
 *             properties:
 *               nome:
 *                 type: string
 *               email:
 *                 type: string
 *               senha:
 *                 type: string
 *     responses:
 *       201:
 *         description: Usuário criado com sucesso
 *       400:
 *         description: Usuário já existe
 */
app.post('/auth/register', async (req, res) => {
    const {nome, email, senha} = req.body;

    const usuarioExistente = usuario.find(u => u.email === email)
    if (usuarioExistente) {
        return res.status(400).json({"message": "E-mail ja cadastrado"})
    }

    const senhaHash = await bcrypt.hash(senha, 10)
    const novoUsuario = {
        id: usuario.length + 1,
        nome,
        email,
        senha: senhaHash
    }

    usuario.push(novoUsuario)
    res.status(201).json({ "message": "Usuario criado com sucesso"})
})

/**
* @swagger
 * /auth/login:
 *   post:
 *     summary: Realiza login do usuário
 *     tags: [Autenticação]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               email:
 *                 type: string
 *               senha:
 *                 type: string
 *     responses:
 *       200:
 *         description: Login realizado com sucesso
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 token:
 *                   type: string
 *                 usuario:
 *                   type: object
 *       401:
 *         description: Credenciais inválidas
 */
app.post('auth/login', async (req, res) => {
    const {email, senha} = req.body

    const usuarioExistente = usuario.find(u => u.email === email)
    const senhaValida = await bcrypt.compare(senha, usuarioExistente.senha)

    if (!senhaValida) {
        return res.status(401).json({"message": "Credenciais invalidas"})
    }

    const token = jwt.sign(
        { id: usuarioExistente.id, nome: usuarioExistente.nome, email: usuarioExistente.email},
        JWT_SECRET,
        { expiresIn: '1h' }
    )

    res.json({ token })
})


app.post('/auth/register', async(req, res) => {
    const {nome, email, senha} = req.body

    const usuarioExistente = usuario.find(u => u.email === email)
    if (usuarioExistente) {
        return res.status(400).json({"message": "E-mail ja cadastrado"})
    }

    const senhaHash = await bcrypt.hash(senha, 10)
    const novoUsuario = {
        id: usuario.lenght +1,
        nome,
        email,
        senha: senhaHash
    }

    usuario.push(novoUsuario)
    res.status(201).json({"message":"Usuario criado com sucesso"})
})

app.post('auth/login', async (req, res) => {
    const {email, senha} = req.body

    const senhaHash = await bcrypt.hash(senha, 10)
    const usuarioExistente = usuario.find(u => u.email === email)

    if(!senhaValida) {
        return res.status(401).json({"message": "Credenciais invalidas"})
    }

    const token = jwt.sign(
        {   id: usuarioExistente.id, nome: usuarioExistente.nome, email: usuarioExistente.email},
            JWT_SECRET,
        { expiresIn: '1h'}
    )

    res.json({ token})
})
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(specs))

app.listen(port, () => {
    console.log("Servidor de API rodando")
})