# -*- coding: utf-8 -*-
"""``python -m dbwm`` 入口。"""

from .cli import main

# 只有在 `python -m dbwm`（包上下文）下才执行；直接运行子模块文件会触发相对导入失败。
if __name__ == "__main__":
    raise SystemExit(main())
