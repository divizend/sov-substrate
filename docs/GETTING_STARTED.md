# Getting started (no technical knowledge needed)

sov looks after your own website, notes and online services, on a computer you control. This page gets you from nothing to your own website on your computer in about five minutes.

## What you need
- A Mac or a Linux computer. (Windows is not supported yet.)
- An internet connection for the first setup. After that, sov works offline.

## Step 1: open the Terminal
The Terminal is a window where you can type instructions for your computer. You only need it to start sov.
- **Mac:** press `Cmd` + `Space`, type `Terminal`, press `Enter`.
- **Linux:** press `Ctrl` + `Alt` + `T`.

## Step 2: paste one line
Copy this line, paste it into the Terminal, and press `Enter`:

```
curl -fsSL https://raw.githubusercontent.com/divizend/sov-substrate/main/install.sh | sh
```

It downloads sov into your home folder. It does not need your computer's administrator password and does not change anything else.

## Step 3: answer two questions
1. **Your name.** It appears on your first website.
2. **A secret sentence**, typed twice. It protects your key (see below). Choose something long you can remember, like a line from a song. Nothing appears on the screen while you type: that is normal.

## Step 4: your browser opens
You see your **control panel**. Your own website is at `http://localhost:8080/`. "localhost" means "this computer": only you can see it for now.

Keep the Terminal window open while you use sov. To stop it, click into the Terminal and press `Ctrl` + `C`. To start it again later, open the Terminal and type `sov start`.

## Step 5: print your recovery sheet (important)
sov saved a file called `sov-recovery-sheet.html` in your home folder. Open it, print it, cut it into its three pieces, and keep them in three different places. Any two pieces bring everything back, even on a new computer. Then delete the file.

## Putting your website online
Rent a small Linux server from any hosting company (they all work; pick one you like). They give you an address that looks like `203.0.113.10` and a way to log in. Then, in the Terminal:

```
sov host bootstrap ssh://root@203.0.113.10
sov host add myserver ssh://root@203.0.113.10
sov push myserver
```

sov installs what it needs there, checks every setting before using it, and keeps the server in the state you described.

## Words you might see
- **Piece / building block:** one part that does one job, like making a web page.
- **System / your setup:** your building blocks and how they are connected.
- **Key:** a secret number that proves changes come from you. Your secret sentence locks it on this computer; your recovery sheet can rebuild it.
- **Revision:** one saved version of your setup, signed with your key.
- **Server / host:** a computer that is always on and connected to the internet.
- **Terminal:** the window from Step 1.
