// Helper to open IndexedDB
async function getKeyFromDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("secrets", 1);
    request.onsuccess = () => {
      const db = request.result;
      const tx = db.transaction("encryption_key", "readonly");
      const store = tx.objectStore("encryption_key");
      const getReq = store.get("key");
      getReq.onsuccess = () => resolve(getReq.result);
      getReq.onerror = () => reject("Key not found");
    };
    request.onerror = () => reject("DB Error");
  });
}

// 1. Listen for Push Event
self.addEventListener('push', async (event) => {
  try {
    const data = event.data.json();
    const cryptoKey = await getKeyFromDB();

    if (!cryptoKey) throw new Error("No decryption key found in storage.");

    // Decode base64url inputs
    const iv = Uint8Array.from(atob(data.iv.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const ciphertext = Uint8Array.from(atob(data.ciphertext.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

    // Decrypt using AES-GCM
    const decryptedBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv },
      cryptoKey,
      ciphertext
    );

    const decodedUrl = new TextDecoder().decode(decryptedBuffer);

    // Validate URL to prevent injection
    if (!decodedUrl.startsWith('http')) throw new Error("Invalid URL protocol");

    // Display Notification
    const options = {
      body: "New Secure Link Received.",
      data: { url: decodedUrl },
      tag: "secure-link-notification", // Prevent tray clutter
      icon: "/icon.png"
    };

    event.waitUntil(self.registration.showNotification(data.title || "Secure Link", options));
  } catch (err) {
    console.error("Push processing failed:", err);
  }
});

// 2. Listen for Notification Click
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const url = event.notification.data.url;
  if (url) {
    event.waitUntil(clients.openWindow(url));
  }
});
