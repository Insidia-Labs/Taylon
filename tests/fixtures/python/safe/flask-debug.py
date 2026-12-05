import os

from flask import Flask

app = Flask(__name__)

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
    app.run(debug=False)


async def main():
    return None


if __name__ == "__main__":
    import asyncio

    asyncio.run(main(), debug=True)
