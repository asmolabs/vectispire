from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/users")
def users(): pass

@app.post("/users", dependencies=[Depends(auth)])
def create(): pass

@login_required
@app.route('/profile')
def profile(): pass

@app.route("/open")
def open_(): pass
