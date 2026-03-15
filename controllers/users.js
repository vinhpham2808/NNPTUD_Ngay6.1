let userModel = require("../schemas/users");
let bcrypt = require('bcrypt')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')

const privateKey = fs.readFileSync(path.join(__dirname, '../private.pem'), 'utf8');

module.exports = {
    CreateAnUser: async function (username, password, email, role, fullName, avatarUrl, status, loginCount) {
        let newItem = new userModel({
            username: username,
            password: password,
            email: email,
            fullName: fullName,
            avatarUrl: avatarUrl,
            status: status,
            role: role,
            loginCount: loginCount
        });
        await newItem.save();
        return newItem;
    },
    GetAllUser: async function () {
        return await userModel
            .find({ isDeleted: false })
    },
    GetUserById: async function (id) {
        try {
            return await userModel
                .findOne({
                    isDeleted: false,
                    _id: id
                })
        } catch (error) {
            return false;
        }
    },
    QueryLogin: async function (username, password) {
        if (!username || !password) {
            return false;
        }
        let user = await userModel.findOne({
            username: username,
            isDeleted: false
        })
        if (user) {
            if (bcrypt.compareSync(password, user.password)) {
                return jwt.sign({
                    id: user.id
                }, privateKey, {
                    algorithm: 'RS256',
                    expiresIn: '1d'
                })
            } else {
                return false;
            }
        } else {
            return false;
        }
    },
    changePassword: async function (userId, oldpassword, newpassword) {
        if (!oldpassword || !newpassword) {
            throw new Error("oldpassword and newpassword are required");
        }
        if (newpassword.length < 8) {
            throw new Error("newpassword must be at least 8 characters long");
        }
        
        // Find user
        let user = await userModel.findOne({ _id: userId, isDeleted: false });
        if (!user) {
            throw new Error("User not found");
        }

        // Check old password
        if (!bcrypt.compareSync(oldpassword, user.password)) {
            throw new Error("Incorrect old password");
        }

        if (bcrypt.compareSync(newpassword, user.password)) {
            throw new Error("newpassword must be different from oldpassword");
        }

        // Update with new password
        const salt = bcrypt.genSaltSync(10);
        const hashedNewPassword = bcrypt.hashSync(newpassword, salt);
        
        let updatedUser = await userModel.findByIdAndUpdate(
            userId,
            { password: hashedNewPassword },
            { new: true }
        );
        return updatedUser;
    }
}