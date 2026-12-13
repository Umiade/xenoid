# Xenoid Frida Scripts

- `xenoid-default.js`: hides common root/Frida/Magisk/Zygisk/Xposed surfaces in app processes.

Load on demand (explicit opt-in inspection session only):

```bash
./xenoid frida start --random-port
./xenoid frida load-script com.example.app frida/scripts/xenoid-default.js
./xenoid inspect cleanup
```
