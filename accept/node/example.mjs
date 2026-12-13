import express from 'express';
import { parseBytes } from 'sigelo';
import { challenge, accept } from './sigelo-accept.mjs';
const app = express().use(express.raw({ type: () => true, limit: '256kb' }));
const json = (f, status) => (req, res) => { try { res.json(f(req)); } catch (e) { res.status(status).json({ error: e.message }); } };
app.get('/sigelo/challenge', json((req) => challenge(req.query.did, 'example.com'), 400));
// body: { challenge, did, sig, bundle }, read strictly; on success put the DID in your session
app.post('/sigelo/login', json((req) => { const b = parseBytes(req.body); return { did: accept(b.challenge, b, b.bundle).did }; }, 401));
app.listen(process.env.PORT ?? 3000);
