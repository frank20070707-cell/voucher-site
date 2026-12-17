const admin = require("firebase-admin");
const crypto = require("crypto");

// 初始化 Firebase Admin（從 Netlify 環境變數讀取金鑰）
if (!admin.apps.length) {
  const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
  });
}

// 產生 14 碼英文數字符號隨機密碼（>= 12 碼）
function generateStrongRandomPassword(length = 14) {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghjkmnpqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%&*+-=?";
  const all = upper + lower + digits + symbols;

  const chars = [
    upper[crypto.randomInt(upper.length)],
    lower[crypto.randomInt(lower.length)],
    digits[crypto.randomInt(digits.length)],
    symbols[crypto.randomInt(symbols.length)],
  ];
  for (let i = chars.length; i < length; i++) {
    chars.push(all[crypto.randomInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: JSON.stringify({ error: "Method Not Allowed" }) };
  }

  try {
    // 1. 驗證呼叫者是否為已登入的管理員
    const authHeader = event.headers.authorization || event.headers.Authorization || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
    if (!idToken) {
      return { statusCode: 401, body: JSON.stringify({ error: "未提供身分驗證權杖" }) };
    }

    const decoded = await admin.auth().verifyIdToken(idToken);
    const callerDoc = await admin.firestore().collection("users").doc(decoded.uid).get();
    if (!callerDoc.exists || callerDoc.data().role !== "admin") {
      return { statusCode: 403, body: JSON.stringify({ error: "權限不足，僅限系統管理員操作" }) };
    }

    // 2. 取得目標使用者的 UID
    const { targetUid } = JSON.parse(event.body || "{}");
    if (!targetUid) {
      return { statusCode: 400, body: JSON.stringify({ error: "缺少目標使用者 UID" }) };
    }

    // 3. 產生 14 碼隨機密碼並直接更新 Firebase Auth
    const newPassword = generateStrongRandomPassword(14);
    await admin.auth().updateUser(targetUid, { password: newPassword });

    // 4. 在 Firestore 標記登入後須強制更換密碼
    await admin.firestore().collection("users").doc(targetUid).set(
      {
        mustChangePassword: true,
        randomPasswordIssuedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    return {
      statusCode: 200,
      body: JSON.stringify({ password: newPassword }),
    };
  } catch (err) {
    return {
      statusCode: 500,
      body: JSON.stringify({ error: err.message || "重設密碼失敗" }),
    };
  }
};