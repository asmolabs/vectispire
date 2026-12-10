router.patch('/api/settings', save);
app.put("/api/settings/:key", passport.authenticate('jwt'), put);
