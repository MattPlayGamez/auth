# Seamless-auth

A versatile and secure authentication module for Node.js applications.



## Features

- Support for multiple storage methods: MongoDB, encrypted file, or in-memory
- User registration and login
- Password hashing with bcrypt
- JWT token verification
- Two-factor authentication (2FA) with QR codes
- Login attempt limiting and user locking
- Password reset and 2FA management

## Installation

Install the module via npm:

```bash
npm install seamless-auth
```

## Usage

Import the desired version of the authenticator:

```javascript
// For MongoDB support
const Authenticator = require('seamless-auth/mongodb');
// For encrypted file storage
const Authenticator = require('seamless-auth/file');
// For in-memory storage
const Authenticator = require('seamless-auth/memory');


```
If you use MongoDB, you NEED to make a schema with these values as a minimum.
You can add as many fields as you need. (e.g., phone number, address)

```javascript
const DB_SCHEMA = {
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    loginAttempts: { type: Number, default: 0 },
    locked: { type: Boolean, default: false },
    emailCode: { type: String, default: "", required: false, unique: true },
    wants2FA: { type: Boolean, default: false },
    secret2FA: String
}
```

Initialize the authenticator with the required parameters:

```javascript
// File / Memory Storage
const auth = new Authenticator();

// MongoDB Storage
const auth = new Authenticator(
    MONGODB_STRING,
    USER_SCHEMA
)

// There are a lot more options available below which are not required.
```
## Options
These contain the default inputs and CAN be changed by `auth.QR_LABEL = "something else";`
- `this.QR_LABEL = "Authenticator";`
- `this.rounds = 12;`
- `this.JWT_SECRET_KEY = "changeme";`
- `this.JWT_OPTIONS = { expiresIn: "1h" };`
- `this.maxLoginAttempts = 13;`
- `this.maxLoginAttempts = this.maxLoginAttempts - 2;`
- `this.DB_FILE_PATH = "./users.db";`
- `this.DB_PASSWORD = "changeme";`
- `this.users = [];`
- `this.OTP_ENCODING = 'base32';`
- `this.lockedText = "User is locked";`
- `this.OTP_WINDOW = 1;` // How many OTP codes can be used before and after the current one (usefull for slower people, recommended 1)
- `this.INVALID_2FA_CODE_TEXT = "Invalid 2FA code";`
- `this.REMOVED_USER_TEXT = "User has been removed";`
- `this.USERNAME_ALREADY_EXISTS_TEXT = "This username already exists";`
- `this.EMAIL_ALREADY_EXISTS_TEXT = "This email already exists";`
- `this.USERNAME_IS_REQUIRED="Username is required";`
- `this.ALLOW_DB_DUMP = false;` // Allowing DB Dumping is disabled by default can be enabled by setting ALLOW_DB_DUMP to true after initializing your class

## API

### `register(userObject)`
Registers a new user.

### `login(username, password, twoFactorCode || null)`
Logs in a user.

### `getInfoFromUser(userId)`
Retrieves user information.

### `getInfoFromCustom(searchType, value)`
Retrieves user information based on a custom search criteria (like email, username,...)

### `verifyToken(token)`
Verifies a JWT token.

### `verify2FA(userId, twoFactorCode)`
Verifies a 2FA code.
Useful for reverifying user identity when accessing sensitive functions

### `resetPassword(userId, newPassword)`
Resets a user's password.

### `changeLoginAttempts(userId, attempts)`
Changes the number of login attempts for a user.

### `lockUser(userId)`
Locks a user account.

### `unlockUser(userId)`
Unlocks a user account.

### `remove2FA(userId)`
Removes 2FA for a user.

### `add2FA(userId)`
Adds 2FA for a user.

### `registerEmailSignin(email)`
Generates a OTP so the user can use passwordless login, using their email

### `verifyEmailSignin(emailCode)`
Verifies the OTP from the user and responds with a valid jwt_token

### `revokeUserTokens(userId)`
Revokes all existing JWT token for that user

### `removeUser(userId)`
Removes a user.

### `isAuthenticated(token)`
Checks if a user is authenticated using the token and it provides the user

## Example
Encrypted File
```javascript
const Authenticator = require('seamless-auth/file.js');
const auth = new Authenticator();

```
Memory storage (ephemeral)

```javascript
import Authenticator from 'seamless-auth/memory'
let USERS = [] // If you want to have existing users, add here
const auth = new Authenticator()
auth.USERS = USERS;
```

```javascript
const Authenticator = require('seamless-auth/file');
const auth = new Authenticator();
// Register a new user
const registerResult = await auth.register({
    email: 'user@example.com',
    password: 'secure_password',
    wants2FA: true
});
console.log(registerResult);

const loginResult = await auth.login('user@example.com', 'secure_password', '123456');
console.log(loginResult);
// OR   
const emailCode = await auth.registerEmailSignin('user@example.com'); // Sent code to users email or phone number

token = await auth.verifyEmailSignin(emailCode) // emailCode is that code that the user sends back, can be because a link he clicked or just when he filled the code in
console.log(token.jwt_token); // It responds with a JSON WEB TOKEN

await auth.revokeUserTokens(userId)
```
Check authentication
```javascript
const user = await Auth.isAuthenticated(token)
if (user) // do something
```

middleware to check authentication
```javascript
const checkAuth = async (req, res,next) => {
    let token = req.cookies.token
    let user = await Auth.isAuthenticated(token)
    if (!user) return res.redirect('/login')
    req.user = user
    next()
}
```

```javascript
import Authenticator from "../mongodb.js";

let DB_SCHEMA = {
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    loginAttempts: { type: Number, default: 0 },
    locked: { type: Boolean, default: false },
    wants2FA: { type: Boolean, default: false },
    secret2FA: String
}


let connectionString = "CONNECTION_STRING" // The connection string for MongoDB
const auth = new Authenticator(connectionString, DB_SCHEMA);

```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## Support

For questions or support, please open an issue on the GitHub repository.
## Security notes

- **Always set a long, random JWT secret** (32+ bytes) — the default is `"changeme"` and the library warns when it is still in use:
  `new Authenticator({ jwtSecret: process.env.JWT_SECRET })` (file/memory) or as third argument for MongoDB. Setting `auth.JWT_SECRET_KEY` after construction still works.
- File storage: pass `new Authenticator({ dbFilePath, dbPassword })` so the DB is loaded with your password from the start. The file is AES-256-GCM encrypted (authenticated), written atomically, and chmodded `0600` where supported. Legacy AES-256-CTR files are still readable and are upgraded on the next save.
- Login returns the same generic `"Invalid credentials"` for unknown users and wrong passwords (with a dummy bcrypt compare for timing), accounts lock after `maxLoginAttempts` failed password **or** 2FA attempts, and returned user objects no longer contain the password hash, 2FA secret, or email sign-in code.
- Email sign-in codes are stored hashed (SHA-256), expire after 15 minutes by default (`emailCodeTtlMs` option), and are single-use.
- MongoDB schema: also include `jwt_version: { type: Number, default: 1 }` and `emailCodeExpiresAt: { type: Number, default: null }`.
