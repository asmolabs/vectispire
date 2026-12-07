package main

func routes(r *gin.Engine, api *gin.RouterGroup) {
	r.GET("/ping", ping)
	api.POST("/orders", AuthMiddleware(), create)
	router.DELETE('/orders/:id', remove)
}
