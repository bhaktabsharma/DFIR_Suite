/**
 * DFIR Toolkit - Electron Main Process
 * Starts the Python FastAPI backend, waits for it to be ready,
 * then opens the main browser window.
 */

const { app, BrowserWindow, ipcMain, dialog, shell } = require("electron");
const crypto = require("crypto");
const path   = require("path");
const http   = require("http");
const { spawn } = require("child_process");

const BACKEND_PORT = 7731;
const BACKEND_URL  = `http://127.0.0.1:${BACKEND_PORT}`;
const API_TOKEN    = crypto.randomBytes(32).toString("hex");
const IS_DEV       = process.argv.includes("--dev");

let mainWindow   = null;
let pythonProcess = null;

// ── Start Python Backend ──────────────────────────────────────────────────────
function startPythonBackend() {
  const projectRoot = path.join(__dirname, "..");
  const pythonCmd   = process.platform === "win32" ? "python" : "python3";
  const script      = path.join(projectRoot, "backend", "main.py");

  console.log(`[Electron] Starting Python backend: ${pythonCmd} ${script}`);

  pythonProcess = spawn(pythonCmd, ["-m", "uvicorn", "backend.main:app",
    "--host", "127.0.0.1", "--port", String(BACKEND_PORT)], {
    cwd:   projectRoot,
    env:   { ...process.env, PYTHONPATH: projectRoot, DFIR_API_TOKEN: API_TOKEN },
    stdio: ["pipe", "pipe", "pipe"],
  });

  pythonProcess.stdout.on("data", (d) => process.stdout.write(`[PY] ${d}`));
  pythonProcess.stderr.on("data", (d) => process.stderr.write(`[PY] ${d}`));
  pythonProcess.on("error", (e) => console.error("[PY Error]", e.message));
  pythonProcess.on("exit",  (c) => console.log(`[PY] Process exited with code ${c}`));

  return pythonProcess;
}

// ── Wait for Backend to be Ready ──────────────────────────────────────────────
function waitForBackend(retries = 30, delayMs = 1000) {
  return new Promise((resolve, reject) => {
    let attempts = 0;
    const check = () => {
      http.get(`${BACKEND_URL}/api/health`, (res) => {
        if (res.statusCode === 200) {
          console.log("[Electron] Backend is ready!");
          resolve();
        } else {
          retry();
        }
      }).on("error", () => retry());
    };
    const retry = () => {
      attempts++;
      if (attempts >= retries) {
        reject(new Error("Backend failed to start after " + retries + " attempts"));
      } else {
        setTimeout(check, delayMs);
      }
    };
    check();
  });
}

// ── Create Main Window ────────────────────────────────────────────────────────
function createWindow() {
  mainWindow = new BrowserWindow({
    width:           1400,
    height:          900,
    minWidth:        1100,
    minHeight:       700,
    backgroundColor: "#0a0e17",
    titleBarStyle:   "hidden",
    frame:           false,
    webPreferences:  {
      preload:          path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration:  false,
    },
    icon: path.join(__dirname, "renderer", "assets", "icon.png"),
  });

  mainWindow.loadFile(path.join(__dirname, "renderer", "index.html"));

  if (IS_DEV) {
    mainWindow.webContents.openDevTools({ mode: "detach" });
  }

  mainWindow.on("closed", () => { mainWindow = null; });
}

// ── App Events ────────────────────────────────────────────────────────────────
app.whenReady().then(async () => {
  startPythonBackend();

  // Show splash window while waiting
  const splash = new BrowserWindow({
    width:           500,
    height:          300,
    frame:           false,
    alwaysOnTop:     true,
    backgroundColor: "#0a0e17",
    webPreferences:  { contextIsolation: true },
  });
  splash.loadFile(path.join(__dirname, "renderer", "splash.html"));

  try {
    await waitForBackend(40, 750);
    splash.close();
    createWindow();
  } catch (e) {
    splash.close();
    dialog.showErrorBox("DFIR Toolkit — Startup Error",
      "The Python backend failed to start.\n\n" +
      "Please make sure Python 3.10+ is installed and you ran install.bat first.\n\n" +
      "Error: " + e.message);
    app.quit();
  }
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

app.on("will-quit", () => {
  if (pythonProcess) {
    pythonProcess.kill();
    console.log("[Electron] Python backend stopped.");
  }
});

// ── IPC Handlers ──────────────────────────────────────────────────────────────
ipcMain.handle("get-backend-url", () => BACKEND_URL);
ipcMain.handle("get-api-token", () => API_TOKEN);
ipcMain.handle("get-app-version", () => app.getVersion());

ipcMain.handle("window-minimize", () => mainWindow?.minimize());
ipcMain.handle("window-maximize", () => {
  mainWindow?.isMaximized() ? mainWindow.unmaximize() : mainWindow.maximize();
});
ipcMain.handle("window-close", () => {
  if (pythonProcess) pythonProcess.kill();
  app.quit();
});

ipcMain.handle("open-folder", async (_, folderPath) => {
  shell.openPath(folderPath);
});

ipcMain.handle("show-open-dialog", async (_, options) => {
  return dialog.showOpenDialog(mainWindow, options);
});

ipcMain.handle("show-save-dialog", async (_, options) => {
  return dialog.showSaveDialog(mainWindow, options);
});
