const fs = require('fs');
const os = require('os');
const path = require('path');
const jwt = require('jsonwebtoken');
const speakeasy = require('speakeasy');
const MemoryAuth = require('./memory.js');
const FileAuth = require('./file.js');

function makeAuth() {
    const auth = new MemoryAuth();
    auth.rounds = 4; // fast for tests only
    auth.JWT_SECRET_KEY = 'test-secret-that-is-long-enough-for-hs256!!';
    return auth;
}

describe('security hardening (memory backend)', () => {
    test('login with unknown user returns generic invalid credentials, not undefined/crash', async () => {
        const auth = makeAuth();
        await expect(auth.login('nobody', 'whatever123')).resolves.toBe(auth.INVALID_CREDENTIALS_TEXT);
    });

    test('register validates username/password before hashing and allows multiple users without email', async () => {
        const auth = makeAuth();
        await expect(auth.register({ password: 'password123' })).resolves.toBe(auth.USERNAME_IS_REQUIRED);
        await expect(auth.register({ username: 'nopass' })).resolves.toBe(auth.PASSWORD_IS_REQUIRED);
        const a = await auth.register({ username: 'a', password: 'password123' });
        const b = await auth.register({ username: 'b', password: 'password123' });
        expect(a.username).toBe('a');
        expect(b.username).toBe('b');
    });

    test('register ignores privileged fields (mass assignment)', async () => {
        const auth = makeAuth();
        const user = await auth.register({
            username: 'mallory', email: 'm@example.com', password: 'password123',
            locked: true, loginAttempts: 99, jwt_version: 999, secret2FA: 'attacker-secret', emailCode: 'known-code',
        });
        const stored = auth.users.find(u => u.username === 'mallory');
        expect(stored.locked).toBe(false);
        expect(stored.loginAttempts).toBe(0);
        expect(stored.jwt_version).toBe(1);
        expect(stored.secret2FA).not.toBe('attacker-secret');
        expect(stored.emailCode).not.toBe('known-code');
        expect(user.password).toBeUndefined();
    });

    test('login/getInfo do not leak password hash or 2FA secret', async () => {
        const auth = makeAuth();
        const reg = await auth.register({ username: 'leak', email: 'l@example.com', password: 'password123', wants2FA: true });
        const code = speakeasy.totp({ secret: reg.secret2FA, encoding: 'base32' });
        const login = await auth.login('leak', 'password123', code);
        expect(login.jwt_token).toBeDefined();
        expect(login.password).toBeUndefined();
        expect(login.secret2FA).toBeUndefined();
        const info = await auth.getInfoFromUser(login._id);
        expect(info.password).toBeUndefined();
        expect(info.secret2FA).toBeUndefined();
    });

    test('account locks after exactly maxLoginAttempts wrong passwords', async () => {
        const auth = makeAuth();
        auth.maxLoginAttempts = 3;
        await auth.register({ username: 'lockme', email: 'lock@example.com', password: 'password123' });
        expect(await auth.login('lockme', 'wrong')).toBe(auth.INVALID_CREDENTIALS_TEXT);
        expect(await auth.login('lockme', 'wrong')).toBe(auth.INVALID_CREDENTIALS_TEXT);
        expect(await auth.login('lockme', 'wrong')).toBe(auth.LOCKED_TEXT);
        expect(await auth.login('lockme', 'password123')).toBe(auth.LOCKED_TEXT);
    });

    test('failed 2FA attempts count towards lockout', async () => {
        const auth = makeAuth();
        auth.maxLoginAttempts = 2;
        await auth.register({ username: 'twofa', email: '2fa@example.com', password: 'password123', wants2FA: true });
        expect(await auth.login('twofa', 'password123', '000000')).toBe(auth.INVALID_2FA_CODE_TEXT);
        expect(await auth.login('twofa', 'password123', '000000')).toBe(auth.LOCKED_TEXT);
    });

    test('verifyToken rejects tokens for deleted/locked users and wrong algorithms', async () => {
        const auth = makeAuth();
        const reg = await auth.register({ username: 'tok', email: 't@example.com', password: 'password123' });
        const login = await auth.login('tok', 'password123');
        expect(await auth.verifyToken(login.jwt_token)).toBeTruthy();
        const noneToken = jwt.sign({ _id: reg._id, version: 1 }, '', { algorithm: 'none' });
        expect(await auth.verifyToken(noneToken)).toBeFalsy();
        await auth.lockUser(reg._id);
        expect(await auth.verifyToken(login.jwt_token)).toBeFalsy();
        await auth.unlockUser(reg._id);
        await auth.removeUser(reg._id);
        expect(await auth.verifyToken(login.jwt_token)).toBeFalsy();
    });

    test('email sign-in code is hashed at rest, expires, single-use, blocked when locked', async () => {
        const auth = makeAuth();
        const reg = await auth.register({ username: 'mail', email: 'mail@example.com', password: 'password123' });
        const code = await auth.registerEmailSignin('mail@example.com');
        const stored = auth.users.find(u => u._id === reg._id);
        expect(stored.emailCode).not.toBe(code);
        const ok = await auth.verifyEmailSignin(code);
        expect(ok.jwt_token).toBeDefined();
        expect(ok.password).toBeUndefined();
        expect(await auth.verifyEmailSignin(code)).toBeNull();

        const code2 = await auth.registerEmailSignin('mail@example.com');
        stored.emailCodeExpiresAt = Date.now() - 1000;
        expect(await auth.verifyEmailSignin(code2)).toBeNull();

        await auth.lockUser(reg._id);
        expect(await auth.registerEmailSignin('mail@example.com')).toBe(auth.LOCKED_TEXT);
    });

    test('setCustomInfo cannot overwrite protected fields or pollute prototypes', async () => {
        const auth = makeAuth();
        const reg = await auth.register({ username: 'custom', email: 'c@example.com', password: 'password123' });
        expect(await auth.setCustomInfo(reg._id, 'password', 'plaintext')).toBeNull();
        expect(await auth.setCustomInfo(reg._id, 'locked', true)).toBeNull();
        expect(await auth.setCustomInfo(reg._id, '__proto__', { polluted: true })).toBeNull();
        expect({}.polluted).toBeUndefined();
        const updated = await auth.setCustomInfo(reg._id, 'displayName', 'Custom');
        expect(updated.displayName).toBe('Custom');
        expect(updated.password).toBeUndefined();
    });

    test('resetPassword requires a non-empty password and revokes old tokens', async () => {
        const auth = makeAuth();
        const reg = await auth.register({ username: 'reset', email: 'r@example.com', password: 'password123' });
        const login = await auth.login('reset', 'password123');
        expect(await auth.resetPassword(reg._id, '')).toBe(auth.PASSWORD_IS_REQUIRED);
        const reset = await auth.resetPassword(reg._id, 'newpassword123');
        expect(reset.password).toBeUndefined();
        expect(await auth.verifyToken(login.jwt_token)).toBeFalsy();
    });
});

describe('security hardening (file backend)', () => {
    test('users.db is authenticated-encrypted, 0600, and tampering is detected', async () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seamless-auth-'));
        const dbPath = path.join(dir, 'users.db');
        const auth = new FileAuth({ dbFilePath: dbPath, dbPassword: 'a-strong-db-password', jwtSecret: 'test-secret-that-is-long-enough-for-hs256!!' });
        auth.rounds = 4;
        await auth.register({ username: 'fileuser', email: 'f@example.com', password: 'password123' });
        const raw = fs.readFileSync(dbPath, 'utf8');
        expect(raw).not.toContain('fileuser');
        expect(raw.startsWith('v2:')).toBe(true);
        if (process.platform !== 'win32') {
            expect(fs.statSync(dbPath).mode & 0o777).toBe(0o600);
        }
        const reloaded = new FileAuth({ dbFilePath: dbPath, dbPassword: 'a-strong-db-password', jwtSecret: 'test-secret-that-is-long-enough-for-hs256!!' });
        expect(reloaded.users).toHaveLength(1);

        const tampered = raw.slice(0, -4) + (raw.endsWith('AAAA') ? 'BBBB' : 'AAAA');
        fs.writeFileSync(dbPath, tampered);
        expect(() => new FileAuth({ dbFilePath: dbPath, dbPassword: 'a-strong-db-password' })).toThrow();
        fs.rmSync(dir, { recursive: true, force: true });
    });
});
