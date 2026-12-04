const cors = require("cors");
// app.use(cors());
app.use(cors({ origin: "https://app.exemple.fr", credentials: true }));
app.use(cors({
  origin: ["https://app.exemple.fr"],
}));
