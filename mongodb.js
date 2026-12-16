const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const speakeasy = require('speakeasy')
const QRCode = require('qrcode')
const mongoose = require('mongoose')
const Crypto = require('node:crypto')

const PROTECTED_FIELDS = new Set(['_id','password','secret2FA','emailCode','emailCodeExpiresAt','locked','loginAttempts','jwt_version','wants2FA','qrCode','__proto__','constructor','prototype']);
// Precomputed bcrypt hash (cost 12) compared against for unknown users so
// login timing does not reveal whether an account exists.
const DUMMY_PASSWORD_HASH = '$2b$12$TGj6BAvQcbwojT6vYqI9eO0z43/whnbqlFtHwDzOvkp8R7fcnDk8O';
function sanitizeUser(user, { includeSecret = false } = {}) {
    if (!user) return user;
    const copy = { ...(typeof user.toObject === 'function' ? user.toObject() : user) };
    delete copy.password;
    delete copy.emailCode;
    delete copy.emailCodeExpiresAt;
    if (!includeSecret) { delete copy.secret2FA; delete copy.qrCode; }
    return copy;
}
function hashEmailCode(code) {
    return Crypto.createHash('sha256').update(String(code)).digest('hex');
}

// Creëer het gebruikersmodel

class Authenticator {

    /**
     * Constructor for the Authenticator class
     * @param {string} MONGODB_CONNECTION_STRING - connection string for MongoDB
     * @param {mongoose.Schema} userSchema - schema for the User model
     */
    constructor(MONGODB_CONNECTION_STRING, userSchema, options = {}) {
        this.QR_LABEL = "Authenticator";
        this.rounds = 12;
        this.JWT_SECRET_KEY = "changeme";
        this.JWT_OPTIONS = { expiresIn: "1h" };
        this.maxLoginAttempts = 3;
        mongoose.connect(MONGODB_CONNECTION_STRING);
        this.User = mongoose.model('User', userSchema)
        this.OTP_ENCODING = 'base32'
        this.LOCKED_TEXT = "User is locked"
        this.OTP_WINDOW = 1 // How many OTP codes can be used before and after the current one (usefull for slower people, recommended 1)
        this.INVALID_2FA_CODE_TEXT = "Invalid 2FA code"
        this.REMOVED_USER_TEXT = "User has been removed"
        this.USER_ALREADY_EXISTS_TEXT = "User already exists"
        this.USERNAME_ALREADY_EXISTS_TEXT = "This username already exists"
        this.EMAIL_ALREADY_EXISTS_TEXT = "This email already exists"
        this.USERNAME_IS_REQUIRED = "Username is required"
        this.PASSWORD_IS_REQUIRED = "Password is required"
        this.INVALID_CREDENTIALS_TEXT = "Invalid credentials"
        this.ALLOW_DB_DUMP = false // Allowing DB Dumping is disabled by default can be enabled by setting ALLOW_DB_DUMP to true after initializing your class
        this.EMAIL_CODE_TTL_MS = options.emailCodeTtlMs ?? 15 * 60 * 1000;
        if (options.jwtSecret) this.JWT_SECRET_KEY = options.jwtSecret;
        if (options.rounds) this.rounds = options.rounds;
        if (this.JWT_SECRET_KEY === 'changeme') console.warn('[seamless-auth] WARNING: JWT_SECRET_KEY is still the default \"changeme\" - set a long random secret before production use.');
    }


    /**
     * Registers a new user
     * @param {object} userObject - object with required keys: email, password, wants2FA, you can add custom keys too
     * @returns {object} - registered user object, or "Gebruiker bestaat al" if user already exists
     * @throws {Error} - any other error
     */
    async register(userObject) {
        try {
            if (!userObject || typeof userObject.username !== 'string' || !userObject.username) return this.USERNAME_IS_REQUIRED
            if (typeof userObject.password !== 'string' || !userObject.password) return this.PASSWORD_IS_REQUIRED
            const existingUser = await this.User.findOne({ username: userObject.username });
            if (existingUser) return this.USERNAME_ALREADY_EXISTS_TEXT
            if (userObject.email) {
                const existingEmail = await this.User.findOne({ email: userObject.email });
                if (existingEmail) return this.EMAIL_ALREADY_EXISTS_TEXT
            }
            const { password, wants2FA, ...rest } = userObject;
            const safeRest = Object.fromEntries(Object.entries(rest).filter(([k]) => !PROTECTED_FIELDS.has(k)));
            const newUser = new this.User({
                ...safeRest,
                wants2FA: !!wants2FA,
                loginAttempts: 0,
                locked: false,
                emailCode: null,
                emailCodeExpiresAt: null,
                password: await bcrypt.hash(password, this.rounds),
                jwt_version: 1
            });
            let qrCode;
            if (newUser.wants2FA) {
                const secret = speakeasy.generateSecret({ name: this.QR_LABEL });
                newUser.secret2FA = secret.base32;
                const otpauth_url = speakeasy.otpauthURL({ secret: secret.base32, label: this.QR_LABEL, encoding: this.OTP_ENCODING });
                qrCode = await QRCode.toDataURL(otpauth_url);
            }
            await newUser.save();
            const returned = sanitizeUser(newUser, { includeSecret: true });
            if (qrCode) returned.qrCode = qrCode;
            return returned;
        } catch (err) {
            if (err.code === 11000) return this.USER_ALREADY_EXISTS_TEXT;
            console.error(err);
            return undefined
        }
    }

    /**
     * Logs in a user
     * @param {string} username - username of the user
     * @param {string} password - password of the user
     * @param {number} twoFactorCode - 2FA code if user has 2FA enabled
     * @returns {object} - logged-in user object with JWT or qrCode if user has 2FA enabled
     * @throws {Error} - any other error
     */
    async login(username, password, twoFactorCode) {
        try {
            if (typeof username !== 'string' || !username) return this.USERNAME_IS_REQUIRED;
            if (typeof password !== 'string' || !password) return this.PASSWORD_IS_REQUIRED;
            const account = await this.User.findOne({ username: username });
            if (!account) {
                await bcrypt.compare(password, DUMMY_PASSWORD_HASH);
                return this.INVALID_CREDENTIALS_TEXT;
            }
            if (account.locked) return this.LOCKED_TEXT
            const result = await bcrypt.compare(password, account.password);
            if (!result) {
                const attempts = (account.loginAttempts || 0) + 1;
                await this.changeLoginAttempts(account._id, attempts)
                if (attempts >= this.maxLoginAttempts) {
                    await this.lockUser(account._id)
                    return this.LOCKED_TEXT
                }
                return this.INVALID_CREDENTIALS_TEXT
            }
            if (account.wants2FA) {
                if (twoFactorCode === undefined || twoFactorCode === null) {
                    const otpauth_url = speakeasy.otpauthURL({ secret: account.secret2FA, label: this.QR_LABEL, encoding: this.OTP_ENCODING });
                    const qrCode = await QRCode.toDataURL(otpauth_url);
                    return { qrCode };
                }
                const verified = speakeasy.totp.verify({ secret: account.secret2FA, encoding: this.OTP_ENCODING, token: String(twoFactorCode), window: this.OTP_WINDOW });
                if (!verified) {
                    const attempts = (account.loginAttempts || 0) + 1;
                    await this.changeLoginAttempts(account._id, attempts)
                    if (attempts >= this.maxLoginAttempts) {
                        await this.lockUser(account._id)
                        return this.LOCKED_TEXT
                    }
                    return this.INVALID_2FA_CODE_TEXT;
                }
            }
            const jwt_token = jwt.sign({ _id: account._id, version: account.jwt_version }, this.JWT_SECRET_KEY, { ...this.JWT_OPTIONS, algorithm: 'HS256' });
            await this.changeLoginAttempts(account._id, 0)
            return { ...sanitizeUser(account), jwt_token };
        } catch (err) {
            console.error(err);
            return undefined;
        }
    }

    /**
     * Generates a one time password and stores it in the user record. This is used
     * for passwordless login, where the user will receive this code and can login
     * with it.
     * @param {string} email - the email of the user
     * @returns {object} - object with a single key: emailCode, the code that the user
     *                    needs to enter to login
     * @throws {Error} - any error that occurs during the process
     */
    async registerEmailSignin(email) {
        try {
            if (typeof email !== 'string' || !email) return null;
            const user = await this.User.findOne({ email: email });
            if (!user) return null;
            if (user.locked) return this.LOCKED_TEXT;
            const emailCode = Crypto.randomUUID()
            await this.User.findOneAndUpdate({ email: email }, { emailCode: hashEmailCode(emailCode), emailCodeExpiresAt: Date.now() + this.EMAIL_CODE_TTL_MS })
            return { emailCode }
        } catch (error) {
            console.error(error)
            return undefined
        }
    }

    /**
     * Verifies a emailCode and returns a valid JWT token for the user
     * @param {string} emailCode - the emailCode to verify
     * @returns {object} - an object with the user info and a valid JWT token
     * @throws {Error} - any error that occurs during the process
     */
    async verifyEmailSignin(emailCode) {
        try {
            if (!emailCode || typeof emailCode !== 'string') return null;
            const user = await this.User.findOne({ emailCode: hashEmailCode(emailCode) });
            if (!user) return null;
            const expired = user.emailCodeExpiresAt && Date.now() > user.emailCodeExpiresAt;
            await this.User.findOneAndUpdate({ _id: user._id }, { emailCode: null, emailCodeExpiresAt: null });
            if (expired || user.locked) return null;
            const jwt_token = jwt.sign({ _id: user._id, version: user.jwt_version }, this.JWT_SECRET_KEY, { ...this.JWT_OPTIONS, algorithm: 'HS256' });
            return { ...sanitizeUser(user), jwt_token };
        } catch (error) {
            console.error(error)
            return undefined
        }
    }

    /**
     * Retrieves user information based on the user ID
     * @param {string} userId - the user ID to retrieve information
     * @returns {object} - an object with the user information
     * @throws {Error} - any error that occurs during the process
     */
    async getInfoFromUser(userId) {
        try {
            const user = await this.User.findOne({ _id: userId });
            return user ? sanitizeUser(user) : null;
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Retrieves user information based on the user's email address
     * @param {string} searchType -Type type to search for
     * @param {string} value - The value to search for
     * @returns {object} - an object with the user information
     * @throws {Error} - any error that occurs during the process
     */
    async getInfoFromCustom(searchType, value) {
        try {
            if (typeof searchType !== 'string' || !/^[A-Za-z0-9_]+$/.test(searchType) || PROTECTED_FIELDS.has(searchType)) return null;
            if (!['string','number','boolean'].includes(typeof value)) return null;
            const user = await this.User.findOne({ [searchType]: value });
            return user ? sanitizeUser(user) : null;
        } catch (error) {
            console.error(error)
        }
    }

    async setCustomInfo(userId, key, value) {
        try {
            if (typeof key !== 'string' || PROTECTED_FIELDS.has(key)) return null;
            const updated = await this.User.findOneAndUpdate({ _id: userId }, { [key]: value }, { new: true });
            return updated ? sanitizeUser(updated) : null;
        } catch (error) {
            console.error(error)
            return undefined
        }
    }

    /**
     * Verifies a JWT token and returns the user information if the token is valid
     * @param {string} token - the JWT token to verify
     * @returns {object} - the user information if the token is valid, otherwise false
     * @throws {Error} - any error that occurs during the process
     */
    async verifyToken(token) {
        try {
            if (typeof token !== 'string' || !token) return false;
            const payload = jwt.verify(token, this.JWT_SECRET_KEY, { algorithms: ['HS256'] });
            const user = await this.User.findOne({ _id: payload._id });
            if (!user || user.locked || user.jwt_version !== payload.version) return false;
            return sanitizeUser(user);
        } catch (error) {
            return false
        }
    }

    /**
     * Verifies a 2FA code for a user
     * @param {string} userId - the user ID to verify the 2FA code for
     * @param {string} twofactorcode - the 2FA code to verify
     * @returns {boolean} - true if the code is valid, false otherwise
     */
    async verify2FA(userId, twofactorcode) {
        try {
            let user = await this.User.findOne({ _id: userId })
            if (!user) return null
            const verified = speakeasy.totp.verify({
                secret: user.secret2FA,
                encoding: this.OTP_ENCODING,
                token: twofactorcode,
                window: this.OTP_WINDOW
            });
            return verified;
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Resets the password of a user
     * @param {string} userId - the user ID to reset the password for
     * @param {string} newPassword - the new password to set
     * @returns {object} - the user object after the password has been reset
     * @throws {Error} - any error that occurs during the process
     */
    async resetPassword(userId, newPassword) {
        try {
            if (typeof newPassword !== 'string' || !newPassword) return this.PASSWORD_IS_REQUIRED;
            const hash = await bcrypt.hash(newPassword, this.rounds);
            const updated = await this.User.findOneAndUpdate({ _id: userId }, { password: hash, loginAttempts: 0 }, { new: true });
            if (!updated) return null;
            await this.revokeUserTokens(userId)
            return sanitizeUser(updated);
        } catch (error) {
            console.error(error)
            return undefined
        }
    }

    /**
     * Changes the number of login attempts for a user
     * @param {string} userId - the user ID to change the login attempts for
     * @param {number} attempts - the new number of login attempts
     * @returns {object} - the user object after the login attempts have been changed
     * @throws {Error} - any error that occurs during the process
     */
    async changeLoginAttempts(userId, attempts) {
        try {
            const updated = await this.User.findOneAndUpdate({ _id: userId }, { loginAttempts: attempts }, { new: true });
            return updated ? sanitizeUser(updated) : null;
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Locks a user from logging in
     * @param {string} userId - the user ID to lock
     * @returns {object} - the user object after the user has been locked
     * @throws {Error} - any error that occurs during the process
     */
    async lockUser(userId) {
        try {
            const updated = await this.User.findOneAndUpdate({ _id: userId }, { locked: true }, { new: true });
            return updated ? sanitizeUser(updated) : null;
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Unlocks a user from logging in
     * @param {string} userId - the user ID to unlock
     * @returns {object} - the user object after the user has been unlocked
     * @throws {Error} - any error that occurs during the process
     */
    async unlockUser(userId) {
        try {
            await this.User.findOneAndUpdate({ _id: userId }, { loginAttempts: 0 }, { new: true });
            const updated = await this.User.findOneAndUpdate({ _id: userId }, { locked: false }, { new: true });
            return updated ? sanitizeUser(updated) : null;
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Revokes all user tokens for a user
     * @param {string} userId - the user ID to revoke all tokens for
     * @returns {object} - the user object after the tokens have been revoked
     * @throws {Error} - any error that occurs during the process
     */
    async revokeUserTokens(userId) {
        try {
            let newVersion = (await this.User.findOne({ _id: userId })).jwt_version + 1
            return await this.User.findOneAndUpdate({ _id: userId }, { jwt_version: newVersion }, { new: false });
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Removes 2FA for a user
     * @param {string} userId - the user ID to remove 2FA for
     * @returns {object} - the user object after 2FA has been removed
     * @throws {Error} - any error that occurs during the process
     */
    async remove2FA(userId) {
        try {
            const updated = await this.User.findOneAndUpdate({ _id: userId }, { wants2FA: false, secret2FA: "", qrCode: "" }, { new: true });
            if (!updated) return null;
            const returned = sanitizeUser(updated); returned.secret2FA = false; returned.qrCode = false; return returned;
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Adds 2FA for a user
     * @param {string} userId - the user ID to add 2FA for
     * @returns {object} - the user object after 2FA has been added
     * @throws {Error} - any error that occurs during the process
     */
    async add2FA(userId) {
        try {
            const user = await this.User.findOne({ _id: userId });
            if (!user) return null;

            const secret = speakeasy.generateSecret({ name: this.QR_LABEL });
            const otpauth_url = speakeasy.otpauthURL({

                secret: secret.base32,
                label: this.QR_LABEL,
                encoding: this.OTP_ENCODING
            });
            const qrCode = await QRCode.toDataURL(otpauth_url);

            const updated = await this.User.findOneAndUpdate({ _id: userId }, { wants2FA: true, secret2FA: secret.base32, qrCode }, { new: true });
            if (!updated) return null;
            const returned = sanitizeUser(updated, { includeSecret: true }); returned.qrCode = qrCode; return returned;
        } catch (error) {
            console.error(error)
        }
    }

    /**
     * Removes a user from the database
     * @param {string} userId - the user ID to remove
     * @returns {string} - "User has been removed" if successful, otherwise an error message
     * @throws {Error} - any error that occurs during the process
     */
    async removeUser(userId) {
        try {
            await this.User.findOneAndDelete({ _id: userId });
            return this.REMOVED_USER_TEXT
        } catch (error) {
            console.error(error)
            return `User with ID ${userId} couldn't be removed`
        }
    }

    /**
     * Retrieves all users from the database
     * @returns {object[]} - an array of user objects
     * @throws {Error} - any error that occurs during the process
     */
    async dumpDB() {
        if (this.ALLOW_DB_DUMP === false) return "DB dumping is disabled"
        try {
            return await this.User.find()
        } catch (error) {
            console.error(error)
            return undefined
        }
    }

    /**
     * Checks if a user is authenticated
     * @param {string} token - the token from the user
     * @returns {boolean} - true if the user is authenticated, false otherwise
     * @throws {Error} - any error that occurs during the process
     */
    async isAuthenticated(token) {
        try {
            let user = await this.verifyToken(token)
            if (!token) {
                return false;
            }
            if (!user) {
                return false;
            }
            return user
        } catch (err) {
            console.log(err)
        }
    }

}

module.exports = Authenticator
