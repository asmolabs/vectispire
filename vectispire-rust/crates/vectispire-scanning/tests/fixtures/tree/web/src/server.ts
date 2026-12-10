import express from 'express';
const app = express();
const router = express.Router();
app.get('/api/items', handler);
router.post("/api/items", jwtAuth, create);
app.delete(`/api/items/:id`, guard, remove);

@Controller('cats')
export class CatsController {
  @Get()
  findAll() {}

  @Get(':id')
  findOne() {}

  @Post("bulk") @UseGuards(AuthGuard)
  bulk() {}

  @Delete(`archive`)
  archive() {}
}
