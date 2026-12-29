from pathlib import Path
import app
app.UI = Path(__file__).resolve().parent / "ui_v3"
if __name__ == "__main__":
    app.main()
