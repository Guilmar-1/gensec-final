from app import create_app

# This is the application entry point.
# It creates the Flask app and starts the development server when run directly.
app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
