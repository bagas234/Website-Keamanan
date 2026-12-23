import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))

    if app.config["APP_ENV"] == "production":
        from waitress import serve

        serve(app, host="0.0.0.0", port=port)
    else:
        app.run(
            host=os.environ.get("HOST", "127.0.0.1"),
            port=port,
            debug=False
        )