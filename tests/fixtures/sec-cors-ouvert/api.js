const cors = require("cors");
const router = require("express").Router();
router.use(cors({ origin: "*" }));
router.use(cors({ origin: true }));
module.exports = router;
