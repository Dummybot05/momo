const express = require('express');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const fsPromises = fs.promises;
const AdmZip = require('adm-zip');
const archiver = require('archiver');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const mime = require('mime-types');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const sharp = require('sharp');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-jwt-key-change-this-in-prod';
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'admin123', 10);
const BASE_DIR = path.resolve(__dirname, process.env.UPLOAD_DIR || '../external_uploads');

if (!fs.existsSync(BASE_DIR)) fs.mkdirSync(BASE_DIR, { recursive: true });

// --- MIDDLEWARES ---
app.use(compression());
app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cors({ origin: true, credentials: true }));

// Security Headers
app.use(helmet({
    contentSecurityPolicy: false, // Required for inline media streaming & previews
    crossOriginResourcePolicy: { policy: "cross-origin" }
}));

// Rate Limiter
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 1000,
    message: { error: 'Too many requests. Please try again later.' }
});
app.use('/api/', apiLimiter);

app.use(express.static(path.join(__dirname, 'public')));

// --- PATH TRAVERSAL GUARD ---
const getSafePath = (reqPath) => {
    if (!reqPath) return BASE_DIR;
    if (reqPath.includes('\0')) throw new Error('Null byte detected');
    
    const safeSuffix = path.normalize(reqPath).replace(/^(\.\.[\/\\])+/, '');
    const targetPath = path.resolve(BASE_DIR, safeSuffix);

    if (targetPath !== BASE_DIR && !targetPath.startsWith(BASE_DIR + path.sep)) {
        throw new Error('Unauthorized directory access');
    }
    return targetPath;
};

// --- AUTHENTICATION MIDDLEWARE ---
const authenticateToken = (req, res, next) => {
    const token = req.cookies.auth_token || req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Authentication required' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Session expired or invalid' });
        req.user = user;
        next();
    });
};

// --- AUTH ROUTES ---
app.post('/api/login', (req, res) => {
    const { password } = req.body;
    if (bcrypt.compareSync(password, ADMIN_PASSWORD_HASH)) {
        const token = jwt.sign({ role: 'admin' }, JWT_SECRET, { expiresIn: '7d' });
        res.cookie('auth_token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production', // Set to false if not using HTTPS locally
            sameSite: 'lax',
            maxAge: 7 * 24 * 60 * 60 * 1000
        });
        return res.json({ success: true });
    }
    res.status(401).json({ error: 'Invalid password' });
});

app.post('/api/logout', (req, res) => {
    res.clearCookie('auth_token');
    res.json({ success: true });
});

// Protect all /api routes below this line
app.use('/api', authenticateToken);

// --- STORAGE CONFIG ---
const storage = multer.diskStorage({
    destination: async (req, file, cb) => {
        try {
            const targetDir = getSafePath(req.query.path || '');
            await fsPromises.mkdir(targetDir, { recursive: true });
            cb(null, targetDir);
        } catch (err) { cb(err); }
    },
    filename: (req, file, cb) => {
        const safeName = path.basename(file.originalname).replace(/[^a-zA-Z0-9._-]/g, '_');
        cb(null, safeName);
    }
});
const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024 * 1024 } }); // 50GB limit

// --- DISK USAGE STATS API ---
app.get('/api/stats', async (req, res) => {
    try {
        const stats = await fsPromises.statfs(BASE_DIR);
        const total = stats.blocks * stats.bsize;
        const free = stats.bfree * stats.bsize;
        const used = total - free;
        res.json({ total, free, used, percentage: ((used / total) * 100).toFixed(1) });
    } catch {
        res.json({ total: 0, free: 0, used: 0, percentage: 0 });
    }
});

// --- LIST FILES & FOLDERS ---
app.get('/api/files', async (req, res) => {
    try {
        const currentPath = req.query.path || '';
        const targetDir = getSafePath(currentPath);

        const items = await fsPromises.readdir(targetDir, { withFileTypes: true });
        const files = await Promise.all(items.map(async (item) => {
            const itemPath = path.join(targetDir, item.name);
            let size = 0, mtime = null;

            try {
                const stat = await fsPromises.stat(itemPath);
                size = stat.size;
                mtime = stat.mtime;
            } catch (e) {}

            const mimeType = mime.lookup(item.name) || 'application/octet-stream';
            return {
                name: item.name,
                isDirectory: item.isDirectory(),
                isZip: item.name.toLowerCase().endsWith('.zip'),
                isImage: mimeType.startsWith('image/'),
                mimeType,
                size: item.isDirectory() ? null : size,
                modified: mtime
            };
        }));

        res.json({ files, currentPath });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// --- FAST THUMBNAIL GENERATOR ---
app.get('/api/thumbnail', async (req, res) => {
    try {
        const { currentPath, fileName } = req.query;
        const filePath = getSafePath(path.join(currentPath || '', fileName));
        const mimeType = mime.lookup(filePath) || '';

        if (!mimeType.startsWith('image/')) return res.status(400).send('Not an image');

        res.setHeader('Cache-Control', 'public, max-age=86400'); // Cache 24 hours
        res.setHeader('Content-Type', 'image/webp');

        sharp(filePath)
            .resize(200, 200, { fit: 'cover' })
            .toFormat('webp', { quality: 75 })
            .pipe(res);
    } catch {
        res.status(404).send('Thumbnail error');
    }
});

// --- STREAM / PREVIEW ---
app.get('/api/preview', async (req, res) => {
    try {
        const { currentPath, fileName } = req.query;
        const filePath = getSafePath(path.join(currentPath || '', fileName));
        const stat = await fsPromises.stat(filePath);
        const fileSize = stat.size;
        const range = req.headers.range;
        const mimeType = mime.lookup(filePath) || 'application/octet-stream';

        if (range) {
            const parts = range.replace(/bytes=/, "").split("-");
            const start = parseInt(parts[0], 10);
            const end = parts[1] ? parseInt(parts[1], 10) : fileSize - 1;
            const chunkSize = (end - start) + 1;
            const file = fs.createReadStream(filePath, { start, end });
            
            res.writeHead(206, {
                'Content-Range': `bytes ${start}-${end}/${fileSize}`,
                'Accept-Ranges': 'bytes',
                'Content-Length': chunkSize,
                'Content-Type': mimeType,
            });
            file.pipe(res);
        } else {
            res.writeHead(200, {
                'Content-Length': fileSize,
                'Content-Type': mimeType,
            });
            fs.createReadStream(filePath).pipe(res);
        }
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// --- DEEP SEARCH ---
app.get('/api/search', async (req, res) => {
    try {
        const query = (req.query.q || '').toLowerCase();
        if (!query) return res.json({ results: [] });

        const results = [];
        async function walk(dir, relativeDir = '') {
            const items = await fsPromises.readdir(dir, { withFileTypes: true });
            for (const item of items) {
                const relPath = path.join(relativeDir, item.name);
                if (item.name.toLowerCase().includes(query)) {
                    results.push({
                        name: item.name,
                        path: relPath,
                        isDirectory: item.isDirectory()
                    });
                }
                if (item.isDirectory() && results.length < 50) {
                    await walk(path.join(dir, item.name), relPath);
                }
            }
        }
        await walk(BASE_DIR);
        res.json({ results });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// --- DOWNLOAD & MANAGEMENT ENDPOINTS ---
app.get('/api/download', async (req, res) => {
    try {
        const filePath = getSafePath(path.join(req.query.currentPath || '', req.query.fileName));
        res.download(filePath, req.query.fileName);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/upload', upload.single('file'), (req, res) => res.json({ success: true }));

app.post('/api/create-folder', async (req, res) => {
    try {
        const targetDir = getSafePath(path.join(req.body.currentPath || '', req.body.folderName));
        await fsPromises.mkdir(targetDir, { recursive: false });
        res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/rename', async (req, res) => {
    try {
        const oldPath = getSafePath(path.join(req.body.currentPath || '', req.body.oldName));
        const newPath = getSafePath(path.join(req.body.currentPath || '', req.body.newName));
        await fsPromises.rename(oldPath, newPath);
        res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/bulk-delete', async (req, res) => {
    try {
        for (const item of req.body.items) {
            await fsPromises.rm(getSafePath(path.join(req.body.currentPath || '', item)), { recursive: true, force: true });
        }
        res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/bulk-move', async (req, res) => {
    try {
        const { currentPath, items, targetFolderPath } = req.body;
        const destinationDir = getSafePath(targetFolderPath || '');

        for (const item of items) {
            const sourcePath = getSafePath(path.join(currentPath || '', item));
            const destinationPath = path.join(destinationDir, item);
            if (destinationDir.startsWith(sourcePath)) throw new Error(`Cannot move ${item} into itself.`);
            await fsPromises.rename(sourcePath, destinationPath);
        }
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.listen(PORT, () => console.log(`🚀 Production CloudOS ready on port ${PORT}`));