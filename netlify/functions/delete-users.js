const admin = require("firebase-admin");

if (!admin.apps.length) {
  const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
  });
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: JSON.stringify({ error: "Method Not Allowed" }) };
  }

  try {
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

    const { uids } = JSON.parse(event.body || "{}");
    if (!Array.isArray(uids) || uids.length === 0) {
      return { statusCode: 400, body: JSON.stringify({ error: "未選擇要刪除的帳號" }) };
    }

    // 過濾掉管理員自己，避免誤刪當前登入帳號
    const targetUids = uids.filter((uid) => uid && uid !== decoded.uid);
    let deletedCount = 0;
    const errors = [];

    for (const uid of targetUids) {
      try {
        try {
          await admin.auth().deleteUser(uid);
        } catch (authErr) {
          // 若 Auth 端已不存在該帳號，仍繼續清除 Firestore 文件
          if (authErr.code !== "auth/user-not-found") throw authErr;
        }
        await admin.firestore().collection("users").doc(uid).delete();
        deletedCount++;
      } catch (err) {
        errors.push({ uid, message: err.message });
      }
    }

    return {
      statusCode: 200,
      body: JSON.stringify({ deletedCount, errors }),
    };
  } catch (err) {
    return {
      statusCode: 500,
      body: JSON.stringify({ error: err.message || "批次刪除帳號失敗" }),
    };
  }
};