//server.js (Node.js + Express)
const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const upload = multer({ dest: 'uploads/', limits: { fileSize: 50 * 1024 * 1024 } }); // 50MB limit
// Ensure uploads dir exists
if (!fs.existsSync('uploads')) {
    fs.mkdirSync('uploads');
}

// In-memory scan history (simple demo)
const scanHistory = [];

app.use(express.static('public'));
app.use(express.json());

// Simulated virus patterns for demo
const virusPatterns = [
    'MALWARE_SIG_001',
    'TROJAN_PATTERN', 
    'VIRUS_HEADER_X',
    'EXPLOIT_CODE',
    'BACKDOOR_KEY'
];

// Simulate CUDA-MPI scanning (for demo purposes)
function simulateScan(filePath) {
    const data = fs.readFileSync(filePath);
    let detections = 0;
    const perPattern = [];

    // Check for virus patterns using Buffer search (works for text and binary)
    virusPatterns.forEach(pattern => {
        const patBuf = Buffer.from(pattern);
        let idx = data.indexOf(patBuf);
        let count = 0;
        while (idx !== -1) {
            count++;
            idx = data.indexOf(patBuf, idx + 1);
        }
        perPattern.push({ pattern, count });
        detections += count;
    });

    return { detections, perPattern };
}

// Endpoint to scan uploaded file
app.post('/api/scan', upload.single('file'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }

    // Multer may set an error if limits exceeded
    if (req.file.size === 0) {
        try { fs.unlinkSync(req.file.path); } catch (e) {}
        return res.status(400).json({ error: 'Uploaded file is empty' });
    }

    const filePath = req.file.path;
    const fileName = req.file.originalname;

    try {
        // Run scan simulation
        // In production: Run actual CUDA-MPI scanner using child_process
        // exec('mpirun -np 2 ./virus_scanner ' + filePath)
        const scanResult = simulateScan(filePath);
        const detections = scanResult.detections;
        // record history
        const scanId = Date.now().toString(36) + '-' + Math.random().toString(36).slice(2,8);
        const scanRecord = {
            id: scanId,
            fileName,
            filePath,
            status: detections === 0 ? 'clean' : 'infected',
            threatsDetected: detections,
            perPattern: scanResult.perPattern,
            scanLog: `Scanned ${fileName}: ${detections} threats detected`,
            timestamp: new Date().toISOString()
        };
        scanHistory.push(scanRecord);
        // keep history bounded
        if (scanHistory.length > 200) scanHistory.shift();

        // keep uploaded file (so user can request a cleaned version)
        res.json(scanRecord);
    } catch (error) {
        try { fs.unlinkSync(filePath); } catch (e) {}
        res.status(500).json({ error: 'Scan failed', details: error.message });
    }
});

// Clean a previously scanned file by removing known patterns
app.post('/api/clean', (req, res) => {
    const { id, replacement } = req.body || {};
    if (!id) return res.status(400).json({ error: 'Missing scan id' });

    const rec = scanHistory.find(s => s.id === id);
    if (!rec) return res.status(404).json({ error: 'Scan record not found' });

    if (!fs.existsSync(rec.filePath)) return res.status(404).json({ error: 'Original file not found' });

    const repl = typeof replacement === 'string' ? replacement : '[CLEANED]';
    let content = fs.readFileSync(rec.filePath, 'utf8');

    virusPatterns.forEach(pat => {
        // global replace
        content = content.split(pat).join(repl);
    });

    const cleanId = 'clean-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2,8);
    const cleanedName = `cleaned-${rec.fileName}`;
    const cleanedPath = path.join('uploads', `${cleanId}-${cleanedName}`);
    fs.writeFileSync(cleanedPath, content, 'utf8');

    // record cleaned file info
    rec.cleaned = { id: cleanId, name: cleanedName, path: cleanedPath };

    res.json({ downloadUrl: `/api/download/${cleanId}` });
});

// Download cleaned file
app.get('/api/download/:id', (req, res) => {
    const cleanId = req.params.id;
    const rec = scanHistory.find(s => s.cleaned && s.cleaned.id === cleanId);
    if (!rec) return res.status(404).send('Not found');
    res.download(rec.cleaned.path, rec.cleaned.name, err => {
        if (err) console.error('Download error', err);
    });
});

// Health endpoint
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok' });
});

// Copy a sample test file into uploads and run a scan (quick test helper)
app.post('/api/upload-test/:name', (req, res) => {
    const name = req.params.name;
    const src = path.join('test_files', name);
    if (!fs.existsSync(src)) return res.status(404).json({ error: 'Test file not found' });

    const destName = `${Date.now().toString(36)}-${name}`;
    const dest = path.join('uploads', destName);
    fs.copyFileSync(src, dest);

    const scanResult = simulateScan(dest);
    const detections = scanResult.detections;
    const scanId = Date.now().toString(36) + '-' + Math.random().toString(36).slice(2,8);
    const scanRecord = {
        id: scanId,
        fileName: name,
        filePath: dest,
        status: detections === 0 ? 'clean' : 'infected',
        threatsDetected: detections,
        perPattern: scanResult.perPattern,
        scanLog: `Scanned ${name}: ${detections} threats detected`,
        timestamp: new Date().toISOString()
    };
    scanHistory.push(scanRecord);
    if (scanHistory.length > 200) scanHistory.shift();

    res.json(scanRecord);
});

// Clear scan history
app.delete('/api/history', (req, res) => {
    scanHistory.length = 0;
    res.json({ ok: true });
});

// Error handler (including multer errors)
app.use((err, req, res, next) => {
    if (err && err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ error: 'File too large' });
    }
    console.error('Server error:', err && err.stack ? err.stack : err);
    res.status(500).json({ error: 'Internal server error' });
});

// Get scan history
app.get('/api/history', (req, res) => {
    // Return recent scans (in-memory)
    res.json({ scans: scanHistory.slice().reverse() });
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});

// NOTE: For actual CUDA-MPI execution in your local environment,
// you'll need to use Node.js child_process module to execute:
// mpirun -np 2 ./virus_scanner <filepath>
// and parse the stdout results