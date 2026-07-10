#!/usr/bin/env python3
"""
MEWC/USDT Asymmetric Market Maker for NonKYC.io
Strategy: Liberal buy pressure + conservative sell wall.

Buy side  — frequent, aggressive limit buys just above the ask.
Sell side — infrequent, wide-spread limit sells well above the bid (off by default).

Features:
  - REST API with HMAC-SHA256 authentication
  - Persistent settings saved to nonkyc_settings.json
  - Configurable buy/sell intervals, order sizes, spreads
  - Real-time market data (price, spread, volume)
  - Live order tracking and trade history
  - Tkinter GUI with dark theme
  - Safety controls: budget limit, price caps, MEWC reserve, emergency stop
"""
import decimal
import json
import hashlib
import hmac
import time
import threading
import os
import sys
import uuid
import logging
from datetime import datetime
from decimal import Decimal, ROUND_DOWN, ROUND_UP
from urllib.parse import urlencode
import http.client
import ssl
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import csv

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# When frozen by PyInstaller --onefile, __file__ points to a temp dir.
# Use the exe's real directory instead so settings persist next to the exe.
if getattr(sys, 'frozen', False):
    _APP_DIR = os.path.dirname(sys.executable)
else:
    _APP_DIR = os.path.dirname(os.path.abspath(__file__))

SETTINGS_FILE = os.path.join(_APP_DIR, "nonkyc_settings.json")
BOT_STATE_FILE = os.path.join(_APP_DIR, "mewc_trader_state.json")
LOG_FILE = os.path.join(_APP_DIR, "mewc_trader.log")

API_BASE = "api.nonkyc.io"
API_PATH = "/api/v2"
SYMBOL = "ETH/USDT"
SYMBOL_UNDERSCORE = "ETH_USDT"

# --- Buy side defaults (liberal — tight to market, frequent) ---
DEFAULT_BUY_INTERVAL = 45          # seconds between buys
DEFAULT_ORDER_USDT = 1.50          # USDT per buy order (per layer)
DEFAULT_BUDGET_USDT = 5000.0       # total max USDT to spend
DEFAULT_MAX_PRICE = 0        # max price willing to pay (safety)
DEFAULT_BUY_MODE = "limit"         # "limit" or "market"
DEFAULT_PRICE_BUMP = 1.0           # % above best ask for aggressive limit buys
DEFAULT_BUY_LAYERS = 3             # number of staggered buy orders per cycle
DEFAULT_BUY_LAYER_STEP = 0.5       # % price step between each layer

# --- Sell side defaults (very conservative — wide spread, infrequent) ---
DEFAULT_SELL_ENABLED = False        # sell side OFF by default
DEFAULT_SELL_INTERVAL = 300         # seconds between sells (5 min)
DEFAULT_SELL_ORDER_USDT = 10.0     # USDT target per sell order
DEFAULT_MIN_SELL_PRICE = 0.00005   # floor — never sell below this
DEFAULT_SELL_SPREAD_PCT = 0     # % above best bid for sell price (very wide)
DEFAULT_MIN_ETH_RESERVE = Decimal("0.00004") # keep at least this much ETH
DEFAULT_MARKET_LAST_BUY_PRICE = 1815.48

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ]
)
logger = logging.getLogger("mewc_trader")


# ---------------------------------------------------------------------------
# NonKYC REST API Client
# ---------------------------------------------------------------------------

class NonKYCApi:
    """Synchronous REST API client for NonKYC.io with HMAC-SHA256 auth."""

    def __init__(self, access_key: str, secret_key: str):
        self.access_key = access_key.strip()
        self.secret_key = secret_key.strip()
        self.base = API_BASE
        self.path = API_PATH

    def _sign(self, payload: str) -> str:
        return hmac.new(
            self.secret_key.encode(),
            payload.encode(),
            hashlib.sha256
        ).hexdigest()

    def _auth_headers_get(self, full_url: str) -> dict:
        nonce = str(int(time.time() * 1000))
        data_to_sign = f"{self.access_key}{full_url}{nonce}"
        signature = self._sign(data_to_sign)
        return {
            "X-API-KEY": self.access_key,
            "X-API-NONCE": nonce,
            "X-API-SIGN": signature,
            "Content-Type": "application/json",
        }

    def _auth_headers_post(self, full_url: str, body_str: str) -> dict:
        nonce = str(int(time.time() * 1000))
        data_to_sign = f"{self.access_key}{full_url}{body_str}{nonce}"
        signature = self._sign(data_to_sign)
        return {
            "X-API-KEY": self.access_key,
            "X-API-NONCE": nonce,
            "X-API-SIGN": signature,
            "Content-Type": "application/json",
        }

    def _request(self, method: str, endpoint: str, params: dict = None,
                 body: dict = None, auth: bool = False) -> dict:
        """Make an HTTPS request to the NonKYC API."""
        url_path = self.path + endpoint
        full_url = f"https://{self.base}{url_path}"

        if params:
            qs = urlencode(params)
            url_path += f"?{qs}"
            full_url += f"?{qs}"

        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(self.base, 443, timeout=30, context=ctx)

        body_str = None
        headers = {"Content-Type": "application/json"}

        if method == "POST" and body is not None:
            body_str = json.dumps(body, separators=(",", ":"))

        if auth:
            if method == "GET":
                headers = self._auth_headers_get(full_url)
            else:
                headers = self._auth_headers_post(full_url, body_str or "")

        conn.request(method, url_path, body=body_str, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode()
        conn.close()

        if resp.status >= 400:
            raise Exception(f"HTTP {resp.status}: {data[:500]}")

        try:
            return json.loads(data)
        except json.JSONDecodeError:
            raise Exception(f"Invalid JSON response: {data[:500]}")

    # -- Public endpoints --

    def get_market_info(self, symbol: str = SYMBOL) -> dict:
        return self._request("GET", "/market/info", params={"symbol": symbol})

    def get_orderbook(self, symbol: str = SYMBOL, limit: int = 10) -> dict:
        return self._request("GET", "/market/orderbook",
                             params={"symbol": symbol, "limit": limit})

    def get_ticker(self, symbol: str = SYMBOL_UNDERSCORE) -> dict:
        return self._request("GET", f"/ticker/{symbol}")

    def get_recent_trades(self, symbol: str = SYMBOL, limit: int = 20) -> list:
        return self._request("GET", "/market/trades",
                             params={"symbol": symbol, "limit": limit})

    def get_server_time(self) -> dict:
        return self._request("GET", "/time")

    # -- Private endpoints --

    def get_balances(self) -> list:
        return self._request("GET", "/balances", auth=True)

    def get_balance(self, ticker: str) -> dict:
        """Get balance for a specific ticker."""
        balances = self.get_balances()
        for b in balances:
            if b.get("asset", "").upper() == ticker.upper():
                return b
        return {"asset": ticker, "available": "0", "held": "0", "pending": "0"}

    def create_order(self, symbol: str, side: str, quantity: str,
                     price: str = None, order_type: str = "limit",
                     user_provided_id: str = None) -> dict:
        body = {
            "symbol": symbol,
            "side": side,
            "type": order_type,
            "quantity": quantity,
        }
        if price is not None:
            body["price"] = price
        if user_provided_id:
            body["userProvidedId"] = user_provided_id
        return self._request("POST", "/createorder", body=body, auth=True)

    def cancel_order(self, order_id: str) -> dict:
        return self._request("POST", "/cancelorder",
                             body={"id": order_id}, auth=True)

    def cancel_all_orders(self, symbol: str = SYMBOL, side: str = "all") -> dict:
        return self._request("POST", "/cancelallorders",
                             body={"symbol": symbol, "side": side}, auth=True)

    def get_my_orders(self, symbol: str = None, status: str = "active",
                      limit: int = 100, skip: int = 0) -> list:
        params = {"status": status, "limit": limit, "skip": skip}
        if symbol:
            params["symbol"] = symbol
        return self._request("GET", "/account/orders", params=params, auth=True)

    def get_my_trades(self, symbol: str = None, limit: int = 50,
                      skip: int = 0) -> list:
        params = {"limit": limit, "skip": skip}
        if symbol:
            params["symbol"] = symbol
        return self._request("GET", "/account/trades", params=params, auth=True)

    def get_order(self, order_id: str) -> dict:
        return self._request("GET", f"/getorder/{order_id}", auth=True)


# ---------------------------------------------------------------------------
# Bot Engine
# ---------------------------------------------------------------------------

class TradingBot:
    """Asymmetric Market Maker: liberal buys + conservative sells."""

    def __init__(self, api: NonKYCApi, log_callback=None):

        self.api = api
        self.log_cb = log_callback or (lambda msg: print(msg))

        self.open_sell_orders = {}
        self.open_buy_orders = {}

        self.use_emergency_market_sell = True
        self.cooldown_seconds = 300
        self.last_emergency_sell = 0
        self.max_loss_pct = Decimal("3.5")  # 3.5%
        self.max_eth_position = Decimal("0.01")
        self.min_profit_pct = Decimal("0.6")
        self.total_fees = Decimal("0")
        self.realized_pnl = Decimal("0")
        self.unrealized_pnl = Decimal("0")
        self.total_fees_paid = Decimal("0")
        self.cost_basis_remaining = Decimal("0")
        self.avg_profit = Decimal("0")
        self.total_hold_time = 0
        self.completed_holds = 0
        self.max_open_buy_orders = 5
        self.max_open_sell_orders = 5
        self.daily_start_pnl = Decimal("0")
        self.daily_pnl = Decimal("0")
        self.daily_start_time = time.time()
        self.winning_trades = 0
        self.losing_trades = 0
        self.distance = Decimal("0")
        self.max_drawdown = Decimal("0")
        self.trailing_stop_enabled = True
        self.trailing_stop_pct = Decimal("0.4")  # 0.4%
        self.trailing_activation_pct = Decimal("0.75")
        self.highest_price_since_entry = Decimal("0")
        self.take_profit_pct = Decimal("1")
        self.break_even_trigger = Decimal("0.6")
        self.break_even_offset = Decimal("0.4")
        self.break_even_stop_price = Decimal("0")

        self.avg_entry_price = Decimal("0")

        # Buy config (liberal defaults)
        self.last_buy_time = 0
        self.last_sell_time = 0
        self.buy_interval = DEFAULT_BUY_INTERVAL
        self.order_usdt = DEFAULT_ORDER_USDT
        self.budget_usdt = DEFAULT_BUDGET_USDT
        self.max_price = DEFAULT_MAX_PRICE
        self.buy_mode = DEFAULT_BUY_MODE
        self.price_bump_pct = DEFAULT_PRICE_BUMP
        self.buy_layers = DEFAULT_BUY_LAYERS
        self.buy_layer_step_pct = DEFAULT_BUY_LAYER_STEP
        self.last_market_buy_price = Decimal(str(DEFAULT_MARKET_LAST_BUY_PRICE))
        self.max_spread = Decimal("15")

        # Sell config (very conservative defaults)
        self.sell_enabled = DEFAULT_SELL_ENABLED
        self.sell_interval = DEFAULT_SELL_INTERVAL
        self.sell_order_usdt = DEFAULT_SELL_ORDER_USDT
        self.min_sell_price = DEFAULT_MIN_SELL_PRICE
        self.sell_spread_pct = 0
        self.min_eth_reserve = Decimal("0.00003")
        self.last_sell_fill_time = 0
        self.sell_cooldown = 300
        self.sell_order_timeout = 300  # 5 minutes

        # Buy state
        self.total_usdt_spent = Decimal("0")
        self.total_eth_bought = Decimal("0")
        self.inventory_lots = []
        self.total_orders = 0
        self.total_fills = 0
        self.buy_history = []

        # Sell state
        self.total_eth_sold = Decimal("0")
        self.total_usdt_received = Decimal("0")
        self.total_sell_orders = 0
        self.total_sell_fills = 0
        self.layer_stats = {}
        self.sell_history = []

        # Market data (updated by polling)
        self.last_price = Decimal("0")
        self.best_bid = Decimal("0")
        self.best_ask = Decimal("0")
        self.volume_24h = ""
        self.change_pct = ""
        self.usdt_balance = Decimal("0")
        self.eth_balance = Decimal("0")

        # Market info
        self.price_decimals = 2
        self.quantity_decimals = 5

        # Thread control
        self.running = False
        self._thread = None
        self._stop_event = threading.Event()

        # Load persisted state + settings
        self._load_state()
        self.load_settings()

        # validate loaded state
        self.validate_state()

    def _log(self, msg):
        logger.info(msg)
        self.log_cb(msg)

    def cancel_stale_sell_orders(self):
        """Cancel sell orders that have been waiting too long."""

        now = time.time()

        for order_id, order in list(self.open_sell_orders.items()):

            created = order.get("created", now)

            age = now - created

            if age < self.sell_order_timeout:
                continue

            self._log(
                f"CANCEL STALE SELL: {order_id[:12]} "
                f"age={age:.0f}s"
            )

            try:
                self.api.cancel_order(order_id)

                del self.open_sell_orders[order_id]

                self._save_state()

            except Exception as e:
                self._log(
                    f"Cancel stale sell failed: {e}"
                )

    def update_trailing_stop(self, current_price):

        if not self.trailing_stop_enabled:
            return

        if self.eth_balance <= self.min_eth_reserve:
            return

        if self.avg_entry_price <= 0:
            return

        current_price = Decimal(str(current_price))

        profit_pct = (
                (current_price - self.avg_entry_price)
                / self.avg_entry_price
                * Decimal("100")
        )

        # Don't start trailing until enough profit
        if profit_pct < self.trailing_activation_pct:
            return

        if current_price > self.highest_price_since_entry:
            self.highest_price_since_entry = current_price

            self._log(
                f"TRAILING HIGH UPDATED: {current_price}"
            )

    def get_trailing_stop_price(self):
        if self.highest_price_since_entry <= 0:
            return Decimal("0")

        return (
                self.highest_price_since_entry
                * (Decimal("1") - self.trailing_stop_pct / Decimal("100"))
        )

    def health_check(self):
        checks = {
            "ETH balance": self.eth_balance,
            "USDT balance": self.usdt_balance,
            "Open buys": len(self.open_buy_orders),
            "Open sells": len(self.open_sell_orders),
            "Cost basis": self.cost_basis_remaining,
            "Realized PnL": self.realized_pnl,
        }

        for name, value in checks.items():
            self._log(f"HEALTH | {name}: {value}")

    def update_avg_entry_price(self):
        """Recalculate average entry including fees."""

        position = (
                self.total_eth_bought -
                self.total_eth_sold
        )

        if position > Decimal("0"):
            self.avg_entry_price = (
                    self.cost_basis_remaining / position
            )
        else:
            self.avg_entry_price = Decimal("0")

    # ---- Settings persistence (nonkyc_settings.json) ----

    def save_settings(self):
        """Save all bot settings into nonkyc_settings.json alongside API keys."""
        self._log("save_settings() called")
        try:
            with open(SETTINGS_FILE, "r") as f:
                data = json.load(f)
        except Exception:
            data = {}

        data["bot_settings"] = {
            "buy_interval": self.buy_interval,
            "order_usdt": self.order_usdt,
            "budget_usdt": self.budget_usdt,
            "max_price": self.max_price,
            "buy_mode": self.buy_mode,
            "price_bump_pct": self.price_bump_pct,
            "buy_layers": self.buy_layers,
            "buy_layer_step_pct": self.buy_layer_step_pct,
            "sell_enabled": self.sell_enabled,
            "sell_interval": self.sell_interval,
            "sell_order_usdt": self.sell_order_usdt,
            "min_sell_price": self.min_sell_price,
            "sell_spread_pct": self.sell_spread_pct,
            "min_eth_reserve": float(self.min_eth_reserve),
        }

        try:
            with open(SETTINGS_FILE, "w") as f:
                self._log(str(data))
                json.dump(data, f, indent=4)
            self._log("Settings saved to nonkyc_settings.json")
        except Exception as e:
            self._log(f"Failed to save settings: {e}")

    def load_settings(self):
        """Load bot settings from nonkyc_settings.json if present."""
        try:
            with open(SETTINGS_FILE, "r") as f:
                data = json.load(f)
            s = data.get("bot_settings")
            if not s:
                return False
            api = data.get("api", {})

            self.api_key = api.get("api_key", "")
            self.secret_key = api.get("secret_key", "")
            self.buy_interval = s.get("buy_interval", DEFAULT_BUY_INTERVAL)
            self.order_usdt = s.get("order_usdt", DEFAULT_ORDER_USDT)
            self.budget_usdt = s.get("budget_usdt", DEFAULT_BUDGET_USDT)
            self.max_price = s.get("max_price", DEFAULT_MAX_PRICE)
            self.buy_mode = s.get("buy_mode", DEFAULT_BUY_MODE)
            self.price_bump_pct = s.get("price_bump_pct", DEFAULT_PRICE_BUMP)
            self.buy_layers = s.get("buy_layers", DEFAULT_BUY_LAYERS)
            self.buy_layer_step_pct = s.get("buy_layer_step_pct", DEFAULT_BUY_LAYER_STEP)

            self.sell_enabled = s.get("sell_enabled", DEFAULT_SELL_ENABLED)
            self.sell_interval = s.get("sell_interval", DEFAULT_SELL_INTERVAL)
            self.sell_order_usdt = s.get("sell_order_usdt", DEFAULT_SELL_ORDER_USDT)
            self.min_sell_price = s.get("min_sell_price", DEFAULT_MIN_SELL_PRICE)
            self.sell_spread_pct = s.get("sell_spread_pct", DEFAULT_SELL_SPREAD_PCT)
            self.min_eth_reserve = Decimal(
                str(s.get("min_eth_reserve", DEFAULT_MIN_ETH_RESERVE))
            )

            # Restore layer stats
            saved_layers = data.get("layer_stats", {})

            self.layer_stats = {}

            for layer, values in saved_layers.items():
                self.layer_stats[int(layer)] = {
                    "qty": Decimal(values.get("qty", "0")),
                    "cost": Decimal(values.get("cost", "0"))
                }

        except FileNotFoundError:
            self._log("No state file found, starting fresh")
            self.layer_stats = {}

            self._log("Loaded saved settings from nonkyc_settings.json")
            return True
        except Exception as e:
            self._log(f"Settings load failed: {e}")
            return False

    def save_trade_csv(self, trade):
        """Append completed trades to CSV."""

        file_exists = os.path.isfile("trades.csv")

        try:
            with open("trades.csv", "a", newline="") as f:
                writer = csv.DictWriter(
                    f,
                    fieldnames=[
                        "time",
                        "side",
                        "price",
                        "qty",
                        "value",
                        "fee",
                        "pnl"
                    ]
                )

                if not file_exists:
                    writer.writeheader()

                writer.writerow(trade)

        except Exception as e:
            self._log(f"CSV save error: {e}")

    # ---- State persistence (mewc_trader_state.json) ----

    def _save_state(self):
        """Persist cumulative session data."""

        state = {
            "total_usdt_spent": str(self.total_usdt_spent),
            "total_eth_bought": str(self.total_eth_bought),
            "total_orders": self.total_orders,
            "total_fills": self.total_fills,
            "buy_history": self.buy_history[-200:],

            "total_eth_sold": str(self.total_eth_sold),
            "total_usdt_received": str(self.total_usdt_received),
            "total_sell_orders": self.total_sell_orders,
            "total_sell_fills": self.total_sell_fills,
            "sell_history": self.sell_history[-200:],

            # Layer stats
            "layer_stats": {
                str(layer): {
                    "qty": str(data["qty"]),
                    "cost": str(data["cost"])
                }
                for layer, data in self.layer_stats.items()
            },

            # PnL tracking
            "realized_pnl": str(self.realized_pnl),
            "total_fees": str(self.total_fees),
            "cost_basis_remaining": str(self.cost_basis_remaining),

            # Inventory_lots
            "inventory_lots": [
                {"qty": str(lot["qty"]), "price": str(lot["price"]),
                 "cost": str(lot["cost"]), "time": lot["time"]}
                for lot in self.inventory_lots
            ],

            # Open order tracking
            "open_buy_orders": {
                order_id: {
                    "price": str(order["price"]),
                    "qty": str(order["qty"]),
                    "filled_qty": str(order.get("filled_qty", "0")),
                    "layer": order.get("layer", 1),
                    "created": order.get("created", time.time()),
                }
                for order_id, order in self.open_sell_orders.items()
            },

            "open_sell_orders": {
                order_id: {
                    "price": str(order["price"]),
                    "qty": str(order["qty"]),
                    "filled_qty": str(order.get("filled_qty", "0")),
                    "created": order.get("created", time.time()),
                }
                for order_id, order in self.open_sell_orders.items()
            },
        }

        try:
            tmp_file = BOT_STATE_FILE + ".tmp"

            with open(tmp_file, "w") as f:
                json.dump(state, f, indent=2)

            os.replace(tmp_file, BOT_STATE_FILE)

        except Exception as e:
            self._log(f"State save failed: {e}")

    def validate_state(self):
        """Check saved state values are sane."""

        if self.total_eth_bought < 0:
            self._log("WARNING: total_eth_bought was negative. Resetting.")
            self.total_eth_bought = Decimal("0")

        if self.total_eth_sold < 0:
            self._log("WARNING: total_eth_sold was negative. Resetting.")
            self.total_eth_sold = Decimal("0")

        if self.total_eth_sold > self.total_eth_bought:
            self._log(
                "WARNING: total ETH sold exceeds bought. Check saved state."
            )

        if self.avg_entry_price < 0:
            self._log("WARNING: avg entry was negative. Resetting.")
            self.avg_entry_price = Decimal("0")

        if self.realized_pnl.is_nan():
            self._log("WARNING: realized PnL invalid. Resetting.")
            self.realized_pnl = Decimal("0")

    def _load_state(self):
        """Restore cumulative session data."""
        if not os.path.exists(BOT_STATE_FILE):
            return
        try:
            with open(BOT_STATE_FILE, "r") as f:
                state = json.load(f)
            self.total_usdt_spent = Decimal(state.get("total_usdt_spent", "0"))
            self.total_eth_bought = Decimal(state.get("total_eth_bought", "0"))
            self.total_orders = state.get("total_orders", 0)
            self.total_fills = state.get("total_fills", 0)
            self.buy_history = state.get("buy_history", [])
            self.open_buy_orders = {}
            self.inventory_lots = [
                {"qty": Decimal(lot["qty"]), "price": Decimal(lot["price"]),
                 "cost": Decimal(lot["cost"]), "time": lot["time"]}
                for lot in state.get("inventory_lots", [])
            ]
            self.realized_pnl = Decimal(
                state.get("realized_pnl", "0")
            )

            self.total_fees = Decimal(
                state.get("total_fees", "0")
            )
            self.cost_basis_remaining = Decimal(
                state.get("cost_basis_remaining", "0")
            )

            for order_id, order in state.get("open_buy_orders", {}).items():
                self.open_buy_orders[order_id] = {
                    "price": Decimal(order["price"]),
                    "qty": Decimal(order["qty"]),
                    "filled_qty": Decimal(order.get("filled_qty", "0")),
                    "layer": order.get("layer", 1),
                    "created": order.get("created", time.time())
                }

            self.open_sell_orders = {}

            for order_id, order in state.get("open_sell_orders", {}).items():
                self.open_sell_orders[order_id] = {
                    "price": Decimal(order["price"]),
                    "qty": Decimal(order["qty"]),
                    "filled_qty": Decimal(order.get("filled_qty", "0")),
                    "created": order.get("created", time.time())
                }
            self.total_eth_sold = Decimal(state.get("total_eth_sold", "0"))
            self.total_usdt_received = Decimal(state.get("total_usdt_received", "0"))
            self.total_sell_orders = state.get("total_sell_orders", 0)
            self.total_sell_fills = state.get("total_sell_fills", 0)
            self.sell_history = state.get("sell_history", [])
            self._log(f"Restored state: {self.total_usdt_spent} USDT spent, "
                      f"{self.total_eth_bought} ETH bought over {self.total_orders} orders | "
                      f"{self.total_eth_sold} ETH sold over {self.total_sell_orders} orders")
        except Exception as e:
            self._log(f"Could not load state: {e}")

    # ---- Market data ----

    def fetch_market_info(self):
        """Fetch market metadata (decimals, etc.)."""
        try:
            info = self.api.get_market_info(SYMBOL)
            self.price_decimals = info.get("priceDecimals", 5)
            self.quantity_decimals = info.get("quantityDecimals", 4)
            self._log(f"Market: {SYMBOL} | priceDecimals={self.price_decimals} "
                      f"quantityDecimals={self.quantity_decimals}")
            return info
        except Exception as e:
            self._log(f"Error fetching market info: {e}")
            return None

    def fetch_market_data(self):
        """Fetch current price, orderbook, and balances."""
        try:
            ticker = self.api.get_ticker(SYMBOL_UNDERSCORE)
            self.last_price = Decimal(str(ticker.get("last_price", "0")))
            self.last_price = Decimal(str(ticker.get("last_price", "0")))
            self.best_bid = Decimal(str(ticker.get("bid", "0")))
            self.best_ask = Decimal(str(ticker.get("ask", "0")))
            self.volume_24h = ticker.get("base_volume", "0")
            self.change_pct = ticker.get("previous_day_price", "")
            self.last_price = Decimal(str(ticker.get("last_price", "0")))

            position = self.total_eth_bought - self.total_eth_sold

            self.unrealized_pnl = (
                (self.last_price - self.avg_entry_price) * position
                if position > 0 else Decimal("0")
            )

            prev = Decimal(str(self.change_pct)) if self.change_pct else Decimal("0")
            if prev > 0 and self.last_price > 0:
                change = ((self.last_price - prev) / prev * 100).quantize(Decimal("0.01"))
                self.change_pct = f"{'+' if change >= 0 else ''}{change}%"
            else:
                self.change_pct = "N/A"

        except Exception as e:
            self._log(f"Error fetching ticker: {e}")

        try:
            usdt_bal = self.api.get_balance("USDT")
            self.usdt_balance = Decimal(str(usdt_bal.get("available", "0")))
            eth_bal = self.api.get_balance("ETH")
            self.eth_balance = Decimal(str(eth_bal.get("available", "0")))
        except Exception as e:
            self._log(f"Error fetching balances: {e}")

    def update_unrealized_pnl(self):
        position = self.total_eth_bought - self.total_eth_sold

        self.unrealized_pnl = (
            (self.last_price - self.avg_entry_price) * position
            if position > 0 else Decimal("0")
        )

    def emergency_market_sell(self):
        """Emergency market sell to exit ETH position immediately."""

        try:
            available = self.eth_balance - self.min_eth_reserve

            if available <= 0:
                self._log(
                    "Emergency sell skipped: no ETH available"
                )
                return None

            qty = available.quantize(
                Decimal("1") / Decimal(10 ** self.quantity_decimals),
                rounding=ROUND_DOWN
            )

            if qty <= 0:
                self._log(
                    "Emergency sell skipped: qty is zero"
                )
                return None

            # Cancel existing limit sells first
            for order_id in list(self.open_sell_orders.keys()):
                try:
                    self.api.cancel_order(order_id)
                    self.open_sell_orders.pop(order_id)

                    self._log(
                        f"Cancelled open sell {order_id[:12]}..."
                    )

                except Exception as e:
                    self._log(
                        f"Cancel failed {order_id}: {e}"
                    )

            order_id = str(uuid.uuid4()).replace("-", "")[:24]

            self._log(
                f"EMERGENCY MARKET SELL: {qty} ETH"
            )

            result = self.api.create_order(
                symbol=SYMBOL,
                side="sell",
                quantity=str(qty),
                order_type="market",
                user_provided_id=order_id,
            )

            # Refresh balances after execution
            before_eth = self.eth_balance
            before_usdt = self.usdt_balance

            self.fetch_market_data()

            after_eth = self.eth_balance
            after_usdt = self.usdt_balance

            sold_qty = before_eth - after_eth
            received = after_usdt - before_usdt

            if sold_qty > 0:

                self.total_sell_fills += 1

                self.total_eth_sold += sold_qty
                self.total_usdt_received += received

                # Cost basis of the sold ETH
                cost_basis = sold_qty * self.avg_entry_price

                # Reduce remaining cost basis
                self.cost_basis_remaining -= cost_basis

                if self.cost_basis_remaining < 0:
                    self.cost_basis_remaining = Decimal("0")

                realized = received - cost_basis
                self.realized_pnl += realized

                # If we've sold essentially everything, reset the position
                remaining = self.eth_balance - self.min_eth_reserve

                if remaining <= Decimal("0"):
                    self.inventory_lots.clear()
                    self.cost_basis_remaining = Decimal("0")
                    self.avg_entry_price = Decimal("0")
                else:
                    self.update_avg_entry_price()

                self.sell_history.append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "price": str(
                        (received / sold_qty).quantize(
                            Decimal("0.01")
                        )
                    ),
                    "qty": str(sold_qty),
                    "revenue": str(
                        received.quantize(
                            Decimal("0.0001")
                        )
                    ),
                    "pnl": str(
                        realized.quantize(
                            Decimal("0.0001")
                        )
                    ),
                    "type": "EMERGENCY"
                })

                self._log(
                    f"EMERGENCY SELL FILLED: {sold_qty} ETH | "
                    f"Remaining ETH: {remaining:.5f} | "
                    f"New Avg Entry: {self.avg_entry_price:.2f} | "
                    f"Realized PnL: {realized:.4f}"
                )


            else:
                self._log(
                    "Emergency sell submitted but no fill detected"
                )
            self.last_emergency_sell = time.time()
            self.break_even_stop_price = Decimal("0")
            self.highest_price_since_entry = Decimal("0")
            self._save_state()

            return result


        except Exception as e:
            self._log(
                f"Emergency sell FAILED: {e}"
            )
            return None

    # ---- Buy side (liberal) ----


    def _calculate_buy_price(self) -> Decimal:
        """Calculate the buy price: slightly above best ask to push price up."""
        if self.best_ask <= 0:
            return Decimal("0")
        price = self.best_ask
        quant = Decimal("1") / Decimal(10 ** self.price_decimals)
        return price.quantize(quant, rounding=ROUND_UP)

    def _calculate_buy_quantity(self, price: Decimal) -> Decimal:
        """Calculate MEWC quantity for a given USDT amount."""
        if price <= 0:
            return Decimal("0")
        qty = Decimal(str(self.order_usdt)) / price
        quant = Decimal("1") / Decimal(10 ** self.quantity_decimals)
        return qty.quantize(quant, rounding=ROUND_DOWN)

    def _place_single_buy(self, price: Decimal, layer: int = 1) -> dict:
        """Place a single buy order at the given price. Returns the API result or None."""
        if len(self.open_buy_orders) >= self.max_open_buy_orders:
            self._log("BUY blocked: too many open buy orders")
            return None

        # Buy cooldown
        if time.time() - self.last_sell_fill_time < self.sell_cooldown:
            return None

        # Crash cooldown
        if time.time() - self.last_emergency_sell < self.cooldown_seconds:
            self._log("BUY blocked: cooldown active")
            return None

        # Budget check
        remaining = Decimal(str(self.budget_usdt)) - self.total_usdt_spent
        if remaining < Decimal(str(self.order_usdt)):
            self._log(f"Budget exhausted: spent {self.total_usdt_spent} / {self.budget_usdt} USDT")
            self.stop()
            return None

        # Balance check
        if self.usdt_balance < Decimal(str(self.order_usdt)):
            self._log(f"Insufficient USDT balance: {self.usdt_balance} < {self.order_usdt}")
            return None

        # Check max eth
        current_exposure = self.eth_balance

        for order in self.open_buy_orders.values():
            current_exposure += order["qty"]

        if current_exposure >= self.max_eth_position:
            self._log("BUY blocked: max ETH exposure reached")
            return None

        if price > Decimal(str(self.max_price)):
            self._log(f"Layer {layer}: price {price} exceeds max price {self.max_price} — skipping")
            return None

        qty = self._calculate_buy_quantity(price)
        if qty <= 0:
            self._log(f"Layer {layer}: calculated quantity is 0 — order too small")
            return None

        cost_usdt = (price * qty).quantize(Decimal("0.00000001"), rounding=ROUND_UP)
        order_id = str(uuid.uuid4()).replace("-", "")[:24]

        self._log(f"BUY REASON: Layer {layer}, "
                  f"Price below max, "f""
                  f"BUY L{layer}: {qty} ETH @ {price} USDT "
                  f"(~{cost_usdt} USDT) [mode={self.buy_mode}]"
                  f"Available USDT: {self.usdt_balance}"
                  )

        try:
            if self.buy_mode == "market":
                result = self.api.create_order(
                    symbol=SYMBOL,
                    side="buy",
                    quantity=str(qty),
                    order_type="market",
                    user_provided_id=order_id,
                )
            else:
                result = self.api.create_order(
                    symbol=SYMBOL,
                    side="buy",
                    quantity=str(qty),
                    price=str(price),
                    order_type="limit",
                    user_provided_id=order_id,
                )

            # Increase reserve after order placement
            self._log(f"total_usdt_spent={type(self.total_usdt_spent)}")
            self._log(f"actual_cost={type(cost_usdt)}")
            self._log(f"total_eth_bought={type(self.total_eth_bought)}")
            self._log(f"exec_qty={type(qty)}")

            self.total_orders += 1

            status = result.get("status", "").lower()
            exchange_order_id = result.get("id")

            if exchange_order_id:
                self.open_buy_orders[exchange_order_id] = {
                    "price": price,
                    "qty": qty,
                    "layer": layer,
                    "filled_qty": Decimal("0"),
                    "time": time.time(),
                }

                self._log(
                    f"BUY order submitted "
                    f"(id={exchange_order_id[:12]}..., qty={qty}, price={price})"
                )

            # Save the buy price for later
            self.last_market_buy_price = price
            self._log(f"Updated last_buy_price to {self.last_market_buy_price}")
            self._save_state()
            return result

        except Exception as e:
            self._log(f"  -> L{layer} Order FAILED: {e}")
            return None

    def place_buy_order(self):
        """Place layered buy orders creating a deeper buy wall."""

        if len(self.open_buy_orders) >= self.max_open_buy_orders:
            self._log("BUY blocked: too many open buy orders")
            return None

        if self.best_bid is None or self.best_ask is None:
            self._log("BUY blocked: no market prices available")
            return None

        spread = self.best_ask - self.best_bid

        if spread > self.max_spread:
            self._log(
                f"BUY blocked: spread too wide ({spread})"
            )
            return None

        if self.eth_balance >= self.max_eth_position:
            self._log(
                f"BUY blocked: max ETH exposure reached "
                f"({self.eth_balance}/{self.max_eth_position} ETH)"
            )
            return None

        if self.eth_balance >= self.max_eth_position:
            self._log(
                f"BUY blocked: max ETH position reached "
                f"({self.eth_balance}/{self.max_eth_position})"
            )
            return None

        inventory_ratio = (
                self.eth_balance /
                self.max_eth_position
        )

        if inventory_ratio >= Decimal("0.6"):
            self._log(
                f"BUY blocked: ETH inventory high "
                f"{inventory_ratio:.0%}"
            )
            return None

        # Confidence score
        score = 0

        if inventory_ratio < Decimal("0.3"):
            score += 1

        if self.avg_entry_price > 0:
            if self.last_price < self.avg_entry_price:
                score += 1

        if spread <= self.max_spread:
            score += 1

        if score < 2:
            self._log(
                f"BUY blocked: confidence too low ({score}/3)"
            )
            return None

        top_price = self._calculate_buy_price()

        if top_price is None or top_price <= 0:
            self._log(
                "Could not determine buy price"
            )
            return None

        layers = max(1, int(self.buy_layers))

        step = (
                Decimal(str(self.buy_layer_step_pct))
                / Decimal("100")
        )

        quant = (
                Decimal("1") /
                Decimal(10 ** self.price_decimals)
        )

        for i in range(layers):

            layer = i + 1

            layer_price = (
                    top_price *
                    (Decimal("1") - step * i)
            ).quantize(
                quant,
                rounding=ROUND_DOWN
            )

            if layer_price <= 0:
                continue

            self._log(
                f"BUY layer {layer}: {layer_price}"
            )

            self._place_single_buy(
                layer_price,
                layer=layer
            )

    # ---- Sell side (very conservative) ----

    def _calculate_sell_price(self) -> Decimal:
        """Calculate sell price using take profit or stop loss."""

        if len(self.open_sell_orders) >= self.max_open_sell_orders:
            self._log("SELL blocked: too many open sell orders")
            return None

        if self.best_bid is None or self.best_bid <= 0:
            self._log(f"Invalid best_bid: {self.best_bid}")
            return Decimal("0")

        if self.avg_entry_price is None or self.avg_entry_price <= 0:
            self._log("No avg entry price available")
            return Decimal("0")

        current = self.best_bid

        if current is None or current <= 0:
            self._log("SELL blocked: invalid best bid")
            return None

        profit_pct = (
                (current - self.avg_entry_price)
                / self.avg_entry_price
                * 100
        )

        # Emergency stop loss
        if (
                profit_pct <= -self.max_loss_pct
                and self.use_emergency_market_sell
        ):
            self._log(
                f"Emergency stop triggered: {profit_pct:.2f}%"
            )

            self.emergency_market_sell()
            self.total_sell_orders += 1

            return None

        # Take profit target price
        profit_target = (
                Decimal("1")
                + self.take_profit_pct / Decimal("100")
        )

        take_profit_price = (
                self.avg_entry_price * profit_target
        )

        # Do not place sell below current bid
        price = max(
            take_profit_price,
            current
        )

        # Round to exchange precision
        quant = Decimal("1") / Decimal(
            10 ** self.price_decimals
        )

        price = price.quantize(
            quant,
            rounding=ROUND_UP
        )

        return price

    def _calculate_sell_quantity(self, price: Decimal) -> Decimal:
        """Calculate MEWC quantity to sell for the target USDT amount, respecting reserve."""
        if price <= 0:
            return Decimal("0")
        available = self.eth_balance - Decimal(str(self.min_eth_reserve))
        if available <= 0:
            return Decimal("0")
        # Calculate MEWC needed to hit the USDT target at the given price
        target_qty = Decimal(str(self.sell_order_usdt)) / price
        qty = min(available, target_qty)
        quant = Decimal("1") / Decimal(10 ** self.quantity_decimals)
        return qty.quantize(quant, rounding=ROUND_DOWN)

    def place_sell_order(self) -> dict:
        """Place conservative sell order with TP and stop loss."""

        self.update_avg_entry_price()

        if not self.sell_enabled:
            return None

        available = self.eth_balance - self.min_eth_reserve

        if available <= 0:
            self._log(
                f"SELL skip: ETH balance {self.eth_balance} "
                f"below reserve {self.min_eth_reserve}"
            )
            return None

        price = self._calculate_sell_price()

        price = self._calculate_sell_price()

        if price is None or price <= 0:
            self._log("SELL skip: invalid price")
            return None

        # Wait until market reaches take profit
        current_profit_pct = (
                (self.best_bid - self.avg_entry_price)
                / self.avg_entry_price
                * 100
        )

        if current_profit_pct < self.take_profit_pct:
            self._log(
                f"SELL waiting: "
                f"{current_profit_pct:.2f}% "
                f"< target {self.take_profit_pct}%"
            )
            return None

        spread = self.best_ask - self.best_bid

        if spread > self.max_spread:
            self._log(
                f"SELL blocked: spread too wide ({spread})"
            )
            return None

        qty = self._calculate_sell_quantity(price)

        if qty <= 0:
            self._log("SELL skip: quantity is zero")
            return None

        # Check profit status
        profit_pct = Decimal("0")

        if self.avg_entry_price > 0:
            profit_pct = (
                    (price - self.avg_entry_price)
                    / self.avg_entry_price
                    * 100
            )

        break_even_stop = Decimal("0")

        if profit_pct >= self.break_even_trigger:
            break_even_stop = (
                    self.avg_entry_price
                    * (
                            Decimal("1")
                            + self.break_even_offset / Decimal("100")
                    )
            )

            self._log(
                f"BREAK EVEN STOP ACTIVE: {break_even_stop}"
            )

        # Take profit / stop loss decision

        take_profit_active = (
                profit_pct >= self.take_profit_pct
        )

        stop_loss_active = (
                profit_pct <= -self.max_loss_pct
        )

        # Break-even only protects the trade.
        # It should NOT trigger a sell by itself.
        break_even_active = (
                profit_pct >= self.break_even_trigger
        )

        if not take_profit_active and not stop_loss_active:
            self._log(
                f"SELL blocked: PnL {profit_pct:.2f}% "
                f"TP target {self.take_profit_pct}%"
            )
            return None

        order_id = str(uuid.uuid4()).replace("-", "")[:24]

        self._log(
            f"SELL REASON: "
            f"Take profit reached, "
            f"Entry: {self.avg_entry_price}, "
            f"Sell: {price} "
            f"Placing SELL: {qty} ETH @ {price} "
            f"| PnL {profit_pct:.2f}%"
        )

        try:

            result = self.api.create_order(
                symbol=SYMBOL,
                side="sell",
                quantity=str(qty),
                price=str(price),
                order_type="limit",
                user_provided_id=order_id,
            )

            self.total_sell_orders += 1

            exchange_order_id = result.get("id")

            if exchange_order_id:

                self.open_sell_orders[exchange_order_id] = {
                    "price": price,
                    "qty": qty,
                    "filled_qty": Decimal("0"),
                    "created": time.time(),
                    "stop_loss": (
                            profit_pct <= -self.max_loss_pct
                    ),
                }

                if profit_pct <= -self.max_loss_pct:
                    self._log(
                        f"STOP LOSS ORDER CREATED "
                        f"id={exchange_order_id[:12]}..."
                    )

                else:
                    self._log(
                        f"SELL ORDER CREATED "
                        f"id={exchange_order_id[:12]}..."
                    )


            else:
                self._log(
                    "SELL order returned no ID"
                )

            self.fetch_market_data()
            self._save_state()

            return result


        except Exception as e:

            self._log(
                f"SELL FAILED: {e}"
            )

            return None

    def check_open_buy_orders(self):
        """Check open buy orders for fills."""

        for order_id in list(self.open_buy_orders.keys()):

            try:
                order = self.api.get_order(order_id)

                status = str(order.get("status", "")).lower()

                total_filled = Decimal(
                    str(order.get("executedQuantity", "0"))
                )

                info = self.open_buy_orders[order_id]

                # Cancel stale buy orders after 1 day
                order_time = info.get("time")

                if order_time is not None:
                    age = time.time() - order_time

                    if age > 86399:
                        try:
                            self.api.cancel_order(order_id)
                            self.open_buy_orders.pop(order_id)

                            self._log(
                                f"Cancelled stale BUY order {order_id[:12]}... "
                                f"after {age:.0f}s"
                            )

                            self._save_state()

                        except Exception as e:
                            self._log(
                                f"Failed to cancel BUY order {order_id[:12]}...: {e}"
                            )

                        continue

                # Only process NEW fills
                old_filled = info.get(
                    "filled_qty",
                    Decimal("0")
                )

                exec_qty = total_filled - old_filled

                if exec_qty <= 0:
                    continue

                # -----------------------------
                # Real fill happened here
                # -----------------------------

                before_eth = self.eth_balance
                before_usdt = self.usdt_balance

                self.fetch_market_data()

                after_eth = self.eth_balance
                after_usdt = self.usdt_balance

                delta_eth = after_eth - before_eth
                delta_usdt = before_usdt - after_usdt

                if delta_eth > 0:
                    self._log(
                        f"Balance changed: +{delta_eth} ETH, "
                        f"-{delta_usdt} USDT"
                    )

                # Remember how much we've already accounted for
                info["filled_qty"] = total_filled

                price = info["price"]

                buy_fill_time = info.get("time", time.time())

                actual_cost = exec_qty * price

                fee = actual_cost * Decimal("0.001")

                # Total fee tracking
                self.total_fees += fee

                # Lifetime buy tracking
                self.total_fills += 1
                self.total_eth_bought += exec_qty
                self.total_usdt_spent += actual_cost

                # Store fee-adjusted cost in FIFO lots
                total_cost = actual_cost + fee

                self.inventory_lots.append({
                    "qty": exec_qty,
                    "price": price,
                    "cost": total_cost,
                    "time": time.time()
                })

                # Current position cost
                self.cost_basis_remaining += total_cost

                layer = info.get("layer", 1)

                if layer not in self.layer_stats:
                    self.layer_stats[layer] = {
                        "qty": Decimal("0"),
                        "cost": Decimal("0")
                    }

                self.layer_stats[layer]["qty"] += exec_qty
                self.layer_stats[layer]["cost"] += total_cost

                self.update_avg_entry_price()

                self.buy_history.append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "price": str(price),
                    "qty": str(exec_qty),
                    "cost": str(actual_cost.quantize(Decimal("0.0001"))),
                    "avg_entry": str(
                        self.avg_entry_price.quantize(Decimal("0.0001"))),
                    "fill_time": time.time(),
                })

                self.save_trade_csv({
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "side": "BUY",
                    "price": str(price),
                    "qty": str(exec_qty),
                    "value": str(actual_cost),
                    "fee": str(fee),
                    "pnl": "0"
                })

                self._log(
                    f"BUY FILLED: {exec_qty} ETH @ {price} | "
                    f"Avg Entry: {self.avg_entry_price}"
                )

                # Remove only when the order is completely filled
                if status in ("filled", "closed", "completed", "done"):
                    self.open_buy_orders.pop(order_id)

                    self._log(
                        f"BUY ORDER COMPLETE: {order_id[:12]}..."
                    )

                self._save_state()

            except Exception as e:
                self._log(
                    f"Error checking buy order {order_id}: {e}"
                )

    def check_open_sell_orders(self):
        """Check open limit sell orders for fills."""

        for order_id in list(self.open_sell_orders.keys()):

            try:
                order = self.api.get_order(order_id)

                status = str(order.get("status", "")).lower()

                exec_qty = Decimal(
                    str(order.get("executedQuantity", "0"))
                )

                info = self.open_sell_orders[order_id]

                # How much we already processed
                old_filled = info.get(
                    "filled_qty",
                    Decimal("0")
                )

                # Only count new fills
                new_fill = exec_qty - old_filled

                if new_fill <= 0:
                    continue

                price = info["price"]

                revenue = new_fill * price

                # Calculate FIFO cost basis and hold time
                cost_basis = Decimal("0")
                hold_time = Decimal("0")
                remaining_to_sell = new_fill

                while remaining_to_sell > 0 and self.inventory_lots:

                    lot = self.inventory_lots[0]

                    used_qty = min(
                        remaining_to_sell,
                        lot["qty"]
                    )

                    # Cost of this sold portion
                    lot_cost = (
                                       lot["cost"] /
                                       lot["qty"]
                               ) * used_qty

                    cost_basis += lot_cost

                    # Weighted hold time
                    hold_time += (
                            Decimal(str(time.time() - lot["time"]))
                            * (used_qty / new_fill)
                    )

                    # Remove sold quantity from the lot
                    lot["qty"] -= used_qty
                    lot["cost"] -= lot_cost

                    remaining_to_sell -= used_qty

                    if lot["qty"] <= 0:
                        self.inventory_lots.pop(0)

                hold_hours = hold_time / Decimal("3600")

                realized = revenue - cost_basis

                self._log(
                    f"DEBUG SELL: "
                    f"Revenue={revenue:.4f} | "
                    f"Cost Basis={cost_basis:.4f} | "
                    f"Profit={realized:.4f}"
                )

                if realized > 0:
                    self.winning_trades += 1
                else:
                    self.losing_trades += 1

                # Update stored fill amount
                info["filled_qty"] = exec_qty

                self.total_sell_fills += 1
                self.total_eth_sold += new_fill


                fee = revenue * Decimal("0.001")  # Change to your exchange fee
                self.total_fees += fee

                self.total_usdt_received += revenue

                # Net realized PnL after fee
                self.realized_pnl += (realized - fee)

                # Recalculate remaining cost basis from remaining inventory
                self.cost_basis_remaining = sum(
                    lot["cost"]
                    for lot in self.inventory_lots
                )

                if self.cost_basis_remaining < 0:
                    self.cost_basis_remaining = Decimal("0")

                self.fetch_market_data()

                # Update average entry after position changes
                self.update_avg_entry_price()

                self.sell_history.append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "price": str(price),
                    "qty": str(new_fill),
                    "revenue": str(
                        revenue.quantize(Decimal("0.0001"))
                    ),
                    "pnl": str(
                        realized.quantize(Decimal("0.0001"))
                    )
                })

                self.save_trade_csv({
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "side": "SELL",
                    "price": str(price),
                    "qty": str(new_fill),
                    "value": str(revenue),
                    "fee": str(fee),
                    "pnl": str(realized)
                })

                self._log(
                    f"SELL FILLED: {new_fill} ETH @ {price} | "
                    f"Hold: {hold_hours:.2f} hrs | "
                    f"Gross: {realized:.4f} | "
                    f"Fee: {fee:.4f} | "
                    f"Net: {(realized - fee):.4f} | "
                    f"Budget Used: {self.total_usdt_spent:.2f}"
                )

                # Remove only when completely filled
                if status in ("filled", "closed", "done"):
                    self.open_sell_orders.pop(order_id)

                    self._log(
                        f"SELL ORDER COMPLETE: {order_id[:12]}..."
                    )

                self._save_state()

            except Exception as e:
                self._log(
                    f"Error checking sell order {order_id}: {e}"
                )

    # ---- Main loop ----

    def _run_loop(self):
        """Main bot loop running in a thread."""
        self._log("Bot started — Asymmetric Market Maker active")

        self.fetch_market_data()
        self.update_avg_entry_price()

        cycle = 0

        while not self._stop_event.is_set():
            now = time.time()

            try:
                # always refresh market data first
                self.fetch_market_data()
                self.check_open_sell_orders()
                self.check_open_buy_orders()

                # 🔥 keep avg entry always correct
                self.update_avg_entry_price()

                position = max(
                    Decimal("0"),
                    self.eth_balance - self.min_eth_reserve
                )

                self.unrealized_pnl = (
                        (self.best_bid - self.avg_entry_price)
                        * position
                )

                # =========================
                # TRAILING STOP
                # =========================
                position = self.eth_balance - self.min_eth_reserve

                if (
                        position > 0
                        and self.avg_entry_price > 0
                ):

                    profit_pct = (
                            (self.best_bid - self.avg_entry_price)
                            / self.avg_entry_price
                            * Decimal("100")
                    )

                    if profit_pct >= self.trailing_activation_pct:
                        self.update_trailing_stop(self.best_bid)

                        stop_price = self.get_trailing_stop_price()

                        if (
                                stop_price > 0
                                and self.best_bid <= stop_price
                        ):
                            self._log(
                                f"TRAILING STOP HIT: "
                                f"{self.best_bid} <= {stop_price}"
                            )

                            self.emergency_market_sell()

                            self.highest_price_since_entry = Decimal("0")

                            self.last_sell_time = now

                            continue

                # =========================
                # BUY LOGIC
                # =========================
                if (now - self.last_buy_time) >= self.buy_interval:
                    self.place_buy_order()
                    self.last_buy_time = now

                # =========================
                # SELL LOGIC
                # =========================
                if self.sell_enabled and (now - self.last_sell_time) >= self.sell_interval:
                    self.cancel_stale_sell_orders()
                    self.place_sell_order()
                    self.last_sell_time = now

                # =========================
                # SUMMARY LOG
                # =========================
                cycle += 1
                if cycle % 10 == 0:
                    net_pnl = self.realized_pnl - self.total_fees
                    self.daily_pnl = self.realized_pnl - self.daily_start_pnl

                    if self.avg_entry_price > 0 and self.last_price > 0:
                        self.distance = (
                                           (self.last_price - self.avg_entry_price)
                                           / self.avg_entry_price
                                   ) * 100

                    for layer, data in self.layer_stats.items():
                        if data["qty"] > 0:
                            avg = data["cost"] / data["qty"]
                            self._log(
                                f"Layer {layer}: "
                                f"{data['qty']} ETH @ avg {avg:.2f}"
                            )

                    if self.total_sell_fills > 0:
                        self.avg_profit = (
                                self.realized_pnl /
                                Decimal(self.total_sell_fills)
                        )

                    if self.unrealized_pnl < self.max_drawdown:
                        self.max_drawdown = self.unrealized_pnl

                    self._log(
                        f"[SUMMARY] ETH: {self.eth_balance:.4f} | "
                        f"Avg Entry: {self.avg_entry_price:.2f} | "
                        f"PnL: U {self.unrealized_pnl:.4f} | "
                        f"R {self.realized_pnl:.4f} | "
                        f"Fees {self.total_fees:.4f} | "
                        f"NET {net_pnl:.4f} | "
                        f"BUY: {self.total_orders}/{self.total_fills} | "
                        f"SELL: {self.total_sell_orders}/{self.total_sell_fills} | "
                        f"Avg Sell Profit: {self.avg_profit:.4f} | "
                        f"Today's PnL: {self.daily_pnl:.4f} USDT | "
                        f"W/L: W {self.winning_trades} | L {self.losing_trades} | "
                        f"Price vs Entry: {self.distance:.2f}% | "
                        f"Max Drawdown: {self.max_drawdown:.2f} | "
                    )

                    if cycle % 50 == 0:
                        self.health_check()

            except Exception:

                self._log(traceback.format_exc())

            # stable pacing (prevents CPU spam + timing drift)
            self._stop_event.wait(1)

        self._log("Bot stopped.")

    def start(self):
        if self.running:
            return
        self.running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self):
        if not self.running:
            return
        self.running = False
        self._stop_event.set()
        self._save_state()
        self._log("Stopping bot...")

    def reset_stats(self):
        """Reset cumulative stats."""
        self.total_usdt_spent = Decimal("0")
        self.total_eth_bought = Decimal("0")
        self.total_orders = 0
        self.total_fills = 0
        self.buy_history = []
        self.total_eth_sold = Decimal("0")
        self.total_usdt_received = Decimal("0")
        self.total_sell_orders = 0
        self.total_sell_fills = 0
        self.sell_history = []
        self._save_state()
        self._log("Stats reset.")


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

DARK_BG = "#1a1a2e"
DARKER_BG = "#16213e"
ACCENT = "#0f3460"
HIGHLIGHT = "#e94560"
TEXT_COLOR = "#eaeaea"
GREEN = "#00e676"
RED = "#ff5252"
GOLD = "#ffd700"
MUTED = "#888888"


class TradingBotGUI:

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("ETH/USDT Market Maker — NonKYC.io")
        self.root.geometry("1060x820")
        self.root.configure(bg=DARK_BG)
        self.root.resizable(True, True)

        # Placeholders (loaded after UI is built)
        self.api = None
        self.bot = None

        # Style
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Dark.TFrame", background=DARK_BG)
        style.configure("Card.TFrame", background=DARKER_BG)
        style.configure("Dark.TLabel", background=DARK_BG, foreground=TEXT_COLOR,
                        font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=DARKER_BG, foreground=TEXT_COLOR,
                        font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=DARK_BG, foreground=GOLD,
                        font=("Segoe UI", 14, "bold"))
        style.configure("Big.TLabel", background=DARKER_BG, foreground=GREEN,
                        font=("Consolas", 18, "bold"))
        style.configure("Stat.TLabel", background=DARKER_BG, foreground=TEXT_COLOR,
                        font=("Consolas", 11))
        style.configure("Green.TButton", background=GREEN, foreground="#000",
                        font=("Segoe UI", 10, "bold"))
        style.configure("Red.TButton", background=RED, foreground="#fff",
                        font=("Segoe UI", 10, "bold"))
        style.configure("Dark.TButton", background=ACCENT, foreground=TEXT_COLOR,
                        font=("Segoe UI", 9))
        style.map("Green.TButton", background=[("active", "#00c853")])
        style.map("Red.TButton", background=[("active", "#d32f2f")])
        style.map("Dark.TButton", background=[("active", "#1a4a7a")])

        self._build_ui()
        self._load_api()
        self._populate_settings_from_bot()
        self._append_log("ETH/USDT Market Maker initialized")
        if self.api:
            self._append_log(f"API key loaded: {self.api.access_key[:8]}...")
        self._update_display()

    def _load_api(self):
        settings = None
        # Try to load existing settings
        try:
            with open(SETTINGS_FILE) as f:
                settings = json.load(f)
        except FileNotFoundError:
            pass  # will prompt below
        except Exception as e:
            _write_crash_log(f"_load_api JSON parse error: {e}")

        # If no settings file or missing keys, show first-run setup dialog
        if not settings or not settings.get("access_key") or not settings.get("secret_key"):
            result = self._show_setup_dialog()
            if result is None:
                self.root.destroy()
                sys.exit(0)
            settings = result

        ak = settings["access_key"].strip()
        sk = settings["secret_key"].strip()
        if not ak or not sk:
            msg = ("API keys are empty.\n\n"
                   "Please re-run and enter valid NonKYC.io API keys.")
            _write_crash_log("_load_api: empty keys after setup")
            self.root.destroy()
            _show_error_window("Config Error", msg)
            sys.exit(1)

        self.api = NonKYCApi(ak, sk)
        self.bot = TradingBot(self.api, log_callback=self._append_log)

    def _show_setup_dialog(self):
        """Show a first-run setup dialog to collect API keys. Returns dict or None."""
        dlg = tk.Toplevel(self.root)
        dlg.title("ETH Trader — First Run Setup")
        dlg.configure(bg="#1e1e2e")
        dlg.geometry("520x340")
        dlg.resizable(False, False)
        dlg.grab_set()
        dlg.transient(self.root)

        result = {"ok": False, "ak": "", "sk": ""}

        tk.Label(dlg, text="Welcome to ETH Trader!", fg="#4fc3f7",
                 bg="#1e1e2e", font=("Segoe UI", 14, "bold")).pack(pady=(16, 4))
        tk.Label(dlg, text="Enter your NonKYC.io API keys to get started.",
                 fg="#aaaaaa", bg="#1e1e2e", font=("Segoe UI", 10)).pack(pady=(0, 12))

        frame = tk.Frame(dlg, bg="#1e1e2e")
        frame.pack(padx=24, fill="x")

        tk.Label(frame, text="Access Key:", fg="#eaeaea", bg="#1e1e2e",
                 font=("Segoe UI", 10), anchor="w").pack(fill="x", pady=(4, 0))
        ak_entry = tk.Entry(frame, font=("Consolas", 11), bg="#2a2a3c",
                            fg="#eaeaea", insertbackground="#eaeaea",
                            relief="flat", bd=4)
        ak_entry.pack(fill="x", pady=(2, 8), ipady=3)

        tk.Label(frame, text="Secret Key:", fg="#eaeaea", bg="#1e1e2e",
                 font=("Segoe UI", 10), anchor="w").pack(fill="x", pady=(4, 0))
        sk_entry = tk.Entry(frame, font=("Consolas", 11), bg="#2a2a3c",
                            fg="#eaeaea", insertbackground="#eaeaea",
                            relief="flat", bd=4, show="*")
        sk_entry.pack(fill="x", pady=(2, 8), ipady=3)

        show_var = tk.BooleanVar(value=False)
        def _toggle_show():
            sk_entry.config(show="" if show_var.get() else "*")
        tk.Checkbutton(frame, text="Show secret key", variable=show_var,
                       command=_toggle_show, fg="#aaaaaa", bg="#1e1e2e",
                       selectcolor="#2a2a3c", activebackground="#1e1e2e",
                       activeforeground="#aaaaaa", font=("Segoe UI", 9)).pack(anchor="w")

        tk.Label(frame, text="Get your keys at: nonkyc.io > Settings > API Keys",
                 fg="#666666", bg="#1e1e2e", font=("Segoe UI", 9)).pack(pady=(8, 0))

        btn_frame = tk.Frame(dlg, bg="#1e1e2e")
        btn_frame.pack(pady=(16, 12))

        def _on_save():
            result["ak"] = ak_entry.get().strip()
            result["sk"] = sk_entry.get().strip()
            if not result["ak"] or not result["sk"]:
                messagebox.showwarning("Missing Keys",
                                       "Both Access Key and Secret Key are required.",
                                       parent=dlg)
                return
            result["ok"] = True
            dlg.destroy()

        def _on_cancel():
            dlg.destroy()

        tk.Button(btn_frame, text="Save & Start", width=14, command=_on_save,
                  bg="#2e7d32", fg="#ffffff", font=("Segoe UI", 10, "bold"),
                  activebackground="#43a047", relief="flat", cursor="hand2").pack(side="left", padx=8)
        tk.Button(btn_frame, text="Cancel", width=10, command=_on_cancel,
                  bg="#555555", fg="#eaeaea", font=("Segoe UI", 10),
                  activebackground="#777777", relief="flat", cursor="hand2").pack(side="left", padx=8)

        ak_entry.focus_set()
        dlg.protocol("WM_DELETE_WINDOW", _on_cancel)
        dlg.wait_window()

        if not result["ok"]:
            return None

        # Save to settings file
        settings = {"access_key": result["ak"], "secret_key": result["sk"]}
        try:
            with open(SETTINGS_FILE, "w") as f:
                json.dump(settings, f, indent=4)
        except Exception as e:
            _write_crash_log(f"Failed to write settings: {e}")
        return settings

    def _populate_settings_from_bot(self):
        """Push bot's current settings (loaded from file or defaults) into GUI fields."""
        if not self.bot:
            return

        def _set(entry, value):
            entry.delete(0, tk.END)
            entry.insert(0, str(value))

        _set(self.interval_entry, self.bot.buy_interval)
        _set(self.order_size_entry, self.bot.order_usdt)
        _set(self.budget_entry, self.bot.budget_usdt)
        _set(self.max_price_entry, self.bot.max_price)
        self.mode_var.set(self.bot.buy_mode)
        _set(self.bump_entry, self.bot.price_bump_pct)
        _set(self.layers_entry, self.bot.buy_layers)
        _set(self.layer_step_entry, self.bot.buy_layer_step_pct)

        self.sell_enabled_var.set(self.bot.sell_enabled)
        _set(self.sell_interval_entry, self.bot.sell_interval)
        _set(self.sell_order_entry, self.bot.sell_order_usdt)
        _set(self.min_sell_price_entry, self.bot.min_sell_price)
        _set(self.sell_spread_entry, self.bot.sell_spread_pct)
        _set(self.reserve_entry, self.bot.min_eth_reserve)

    def _build_ui(self):
        # Top bar
        top = ttk.Frame(self.root, style="Dark.TFrame")
        top.pack(fill=tk.X, padx=10, pady=(10, 5))

        ttk.Label(top, text="\U0001f431 ETH/USDT Market Maker", style="Title.TLabel").pack(side=tk.LEFT)
        ttk.Label(top, text="NonKYC.io", style="Dark.TLabel",
                  font=("Segoe UI", 10, "italic")).pack(side=tk.LEFT, padx=(10, 0))

        # Status indicator
        self.status_label = ttk.Label(top, text="\u25cf STOPPED", style="Dark.TLabel",
                                      foreground=RED, font=("Segoe UI", 10, "bold"))
        self.status_label.pack(side=tk.RIGHT)

        # Main paned layout
        main = ttk.Frame(self.root, style="Dark.TFrame")
        main.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # Left column — market data + stats
        left = ttk.Frame(main, style="Dark.TFrame", width=400)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))

        # Market data card
        market_card = ttk.LabelFrame(left, text=" Market Data ",
                                     style="Card.TFrame")
        market_card.configure(labelwidget=self._card_label("\U0001f4ca Market Data"))
        market_card.pack(fill=tk.X, pady=(0, 5))
        market_card.configure(style="Card.TFrame")

        mf = ttk.Frame(market_card, style="Card.TFrame")
        mf.pack(fill=tk.X, padx=10, pady=5)

        self.price_var = tk.StringVar(value="--")
        self.bid_var = tk.StringVar(value="--")
        self.ask_var = tk.StringVar(value="--")
        self.spread_var = tk.StringVar(value="--")
        self.vol_var = tk.StringVar(value="--")
        self.change_var = tk.StringVar(value="--")

        ttk.Label(mf, text="Last Price:", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(mf, textvariable=self.price_var, style="Big.TLabel").grid(row=0, column=1, sticky="e", padx=(10, 0))

        labels = [("Best Bid:", self.bid_var), ("Best Ask:", self.ask_var),
                  ("Spread:", self.spread_var), ("24h Volume:", self.vol_var),
                  ("24h Change:", self.change_var)]
        for i, (lbl, var) in enumerate(labels, start=1):
            ttk.Label(mf, text=lbl, style="Card.TLabel").grid(row=i, column=0, sticky="w", pady=1)
            ttk.Label(mf, textvariable=var, style="Stat.TLabel").grid(row=i, column=1, sticky="e", pady=1)

        mf.columnconfigure(1, weight=1)

        # Balance card
        bal_card = ttk.Frame(left, style="Card.TFrame")
        bal_card.pack(fill=tk.X, pady=(0, 5))

        bf = ttk.Frame(bal_card, style="Card.TFrame")
        bf.pack(fill=tk.X, padx=10, pady=5)

        self.usdt_bal_var = tk.StringVar(value="--")
        self.eth_bal_var = tk.StringVar(value="--")

        ttk.Label(bf, text="\U0001f4b0 Balances", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(bf, text="USDT:", style="Card.TLabel").grid(row=1, column=0, sticky="w")
        ttk.Label(bf, textvariable=self.usdt_bal_var, style="Stat.TLabel").grid(row=1, column=1, sticky="e")
        ttk.Label(bf, text="ETH:", style="Card.TLabel").grid(row=2, column=0, sticky="w")
        ttk.Label(bf, textvariable=self.eth_bal_var, style="Stat.TLabel").grid(row=2, column=1, sticky="e")
        bf.columnconfigure(1, weight=1)

        # Bot stats card — Buy
        stats_card = ttk.Frame(left, style="Card.TFrame")
        stats_card.pack(fill=tk.X, pady=(0, 5))

        sf = ttk.Frame(stats_card, style="Card.TFrame")
        sf.pack(fill=tk.X, padx=10, pady=5)

        self.orders_var = tk.StringVar(value="0")
        self.fills_var = tk.StringVar(value="0")
        self.spent_var = tk.StringVar(value="0.0000")
        self.bought_var = tk.StringVar(value="0")
        self.avg_var = tk.StringVar(value="--")
        self.budget_remain_var = tk.StringVar(value="--")

        ttk.Label(sf, text="\U0001f4c8 Buy Stats", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")

        stat_labels = [("Orders Placed:", self.orders_var),
                       ("Orders Filled:", self.fills_var),
                       ("USDT Spent:", self.spent_var),
                       ("ETH Bought:", self.bought_var),
                       ("Avg Buy Price:", self.avg_var),
                       ("Budget Left:", self.budget_remain_var)]
        for i, (lbl, var) in enumerate(stat_labels, start=1):
            ttk.Label(sf, text=lbl, style="Card.TLabel").grid(row=i, column=0, sticky="w", pady=1)
            ttk.Label(sf, textvariable=var, style="Stat.TLabel").grid(row=i, column=1, sticky="e", pady=1)
        sf.columnconfigure(1, weight=1)

        # Bot stats card — Sell
        sell_stats_card = ttk.Frame(left, style="Card.TFrame")
        sell_stats_card.pack(fill=tk.X, pady=(0, 5))

        ssf = ttk.Frame(sell_stats_card, style="Card.TFrame")
        ssf.pack(fill=tk.X, padx=10, pady=5)

        self.sell_orders_var = tk.StringVar(value="0")
        self.sell_fills_var = tk.StringVar(value="0")
        self.sell_received_var = tk.StringVar(value="0.0000")
        self.sell_sold_var = tk.StringVar(value="0")

        ttk.Label(ssf, text="\U0001f4c9 Sell Stats", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")

        sell_stat_labels = [("Sell Orders:", self.sell_orders_var),
                            ("Sell Fills:", self.sell_fills_var),
                            ("USDT Received:", self.sell_received_var),
                            ("ETH Sold:", self.sell_sold_var)]
        for i, (lbl, var) in enumerate(sell_stat_labels, start=1):
            ttk.Label(ssf, text=lbl, style="Card.TLabel").grid(row=i, column=0, sticky="w", pady=1)
            ttk.Label(ssf, textvariable=var, style="Stat.TLabel").grid(row=i, column=1, sticky="e", pady=1)
        ssf.columnconfigure(1, weight=1)

        # Right column — controls + log
        right = ttk.Frame(main, style="Dark.TFrame", width=550)
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))

        # ---- Buy Settings card ----
        buy_ctrl_card = ttk.Frame(right, style="Card.TFrame")
        buy_ctrl_card.pack(fill=tk.X, pady=(0, 5))

        bcf = ttk.Frame(buy_ctrl_card, style="Card.TFrame")
        bcf.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(bcf, text="\u2699\ufe0f Buy Settings (liberal)", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=4, sticky="w")

        # Row 1: interval + order size
        ttk.Label(bcf, text="Buy Interval (s):", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=2)
        self.interval_entry = ttk.Entry(bcf, width=8)
        self.interval_entry.insert(0, str(DEFAULT_BUY_INTERVAL))
        self.interval_entry.grid(row=1, column=1, padx=(5, 15), pady=2)

        ttk.Label(bcf, text="Order Size (USDT):", style="Card.TLabel").grid(row=1, column=2, sticky="w", pady=2)
        self.order_size_entry = ttk.Entry(bcf, width=8)
        self.order_size_entry.insert(0, str(DEFAULT_ORDER_USDT))
        self.order_size_entry.grid(row=1, column=3, padx=(5, 0), pady=2)

        # Row 2: budget + max price
        ttk.Label(bcf, text="Total Budget (USDT):", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=2)
        self.budget_entry = ttk.Entry(bcf, width=8)
        self.budget_entry.insert(0, str(DEFAULT_BUDGET_USDT))
        self.budget_entry.grid(row=2, column=1, padx=(5, 15), pady=2)

        ttk.Label(bcf, text="Max Price (USDT):", style="Card.TLabel").grid(row=2, column=2, sticky="w", pady=2)
        self.max_price_entry = ttk.Entry(bcf, width=10)
        self.max_price_entry.insert(0, str(DEFAULT_MAX_PRICE))
        self.max_price_entry.grid(row=2, column=3, padx=(5, 0), pady=2)

        # Row 3: buy mode + price bump
        ttk.Label(bcf, text="Buy Mode:", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=2)
        self.mode_var = tk.StringVar(value=DEFAULT_BUY_MODE)
        mode_frame = ttk.Frame(bcf, style="Card.TFrame")
        mode_frame.grid(row=3, column=1, sticky="w", padx=(5, 15), pady=2)
        ttk.Radiobutton(mode_frame, text="Limit", variable=self.mode_var, value="limit").pack(side=tk.LEFT)
        ttk.Radiobutton(mode_frame, text="Market", variable=self.mode_var, value="market").pack(side=tk.LEFT, padx=(5, 0))

        ttk.Label(bcf, text="Price Bump %:", style="Card.TLabel").grid(row=3, column=2, sticky="w", pady=2)
        self.bump_entry = ttk.Entry(bcf, width=8)
        self.bump_entry.insert(0, str(DEFAULT_PRICE_BUMP))
        self.bump_entry.grid(row=3, column=3, padx=(5, 0), pady=2)

        # Row 4: buy layers + layer step
        ttk.Label(bcf, text="Buy Layers:", style="Card.TLabel").grid(row=4, column=0, sticky="w", pady=2)
        self.layers_entry = ttk.Entry(bcf, width=8)
        self.layers_entry.insert(0, str(DEFAULT_BUY_LAYERS))
        self.layers_entry.grid(row=4, column=1, padx=(5, 15), pady=2)

        ttk.Label(bcf, text="Layer Step %:", style="Card.TLabel").grid(row=4, column=2, sticky="w", pady=2)
        self.layer_step_entry = ttk.Entry(bcf, width=8)
        self.layer_step_entry.insert(0, str(DEFAULT_BUY_LAYER_STEP))
        self.layer_step_entry.grid(row=4, column=3, padx=(5, 0), pady=2)

        # ---- Sell Settings card ----
        sell_ctrl_card = ttk.Frame(right, style="Card.TFrame")
        sell_ctrl_card.pack(fill=tk.X, pady=(0, 5))

        scf = ttk.Frame(sell_ctrl_card, style="Card.TFrame")
        scf.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(scf, text="\U0001f6e1\ufe0f Sell Settings (conservative)", style="Card.TLabel",
                  font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=3, sticky="w")

        self.sell_enabled_var = tk.BooleanVar(value=DEFAULT_SELL_ENABLED)
        sell_chk = tk.Checkbutton(scf, text="Enable Sell Side", variable=self.sell_enabled_var,
                                  bg=DARKER_BG, fg=TEXT_COLOR, selectcolor=ACCENT,
                                  activebackground=DARKER_BG, activeforeground=TEXT_COLOR,
                                  font=("Segoe UI", 9))
        sell_chk.grid(row=0, column=3, sticky="e", pady=2)

        # Row 1: sell interval + order size
        ttk.Label(scf, text="Sell Interval (s):", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=2)
        self.sell_interval_entry = ttk.Entry(scf, width=8)
        self.sell_interval_entry.insert(0, str(DEFAULT_SELL_INTERVAL))
        self.sell_interval_entry.grid(row=1, column=1, padx=(5, 15), pady=2)

        ttk.Label(scf, text="USDT per Sell:", style="Card.TLabel").grid(row=1, column=2, sticky="w", pady=2)
        self.sell_order_entry = ttk.Entry(scf, width=10)
        self.sell_order_entry.insert(0, str(DEFAULT_SELL_ORDER_USDT))
        self.sell_order_entry.grid(row=1, column=3, padx=(5, 0), pady=2)

        # Row 2: min price + spread
        ttk.Label(scf, text="Min Sell Price:", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=2)
        self.min_sell_price_entry = ttk.Entry(scf, width=10)
        self.min_sell_price_entry.insert(0, str(DEFAULT_MIN_SELL_PRICE))
        self.min_sell_price_entry.grid(row=2, column=1, padx=(5, 15), pady=2)

        ttk.Label(scf, text="Sell Spread %:", style="Card.TLabel").grid(row=2, column=2, sticky="w", pady=2)
        self.sell_spread_entry = ttk.Entry(scf, width=8)
        self.sell_spread_entry.insert(0, str(DEFAULT_SELL_SPREAD_PCT))
        self.sell_spread_entry.grid(row=2, column=3, padx=(5, 0), pady=2)

        # Row 3: MEWC reserve
        ttk.Label(scf, text="ETH Reserve:", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=2)
        self.reserve_entry = ttk.Entry(scf, width=10)
        self.reserve_entry.insert(0, str(DEFAULT_MIN_ETH_RESERVE))
        self.reserve_entry.grid(row=3, column=1, padx=(5, 15), pady=2)

        # Buttons
        btn_frame = ttk.Frame(right, style="Dark.TFrame")
        btn_frame.pack(fill=tk.X, pady=(5, 5))

        self.start_btn = tk.Button(btn_frame, text="\u25b6  START", bg=GREEN, fg="#000",
                                   font=("Segoe UI", 11, "bold"), width=12,
                                   command=self._start_bot, relief=tk.FLAT)
        self.start_btn.pack(side=tk.LEFT, padx=(0, 5))

        self.stop_btn = tk.Button(btn_frame, text="\u23f9  STOP", bg=RED, fg="#fff",
                                  font=("Segoe UI", 11, "bold"), width=12,
                                  command=self._stop_bot, relief=tk.FLAT, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 5))

        tk.Button(btn_frame, text="\U0001f4be Save Settings", bg="#1976d2", fg="#fff",
                  font=("Segoe UI", 9, "bold"), command=self._save_settings,
                  relief=tk.FLAT).pack(side=tk.LEFT, padx=(0, 5))

        tk.Button(btn_frame, text="Refresh", bg=ACCENT, fg=TEXT_COLOR,
                  font=("Segoe UI", 9), command=self._manual_refresh,
                  relief=tk.FLAT).pack(side=tk.LEFT, padx=(0, 5))

        tk.Button(btn_frame, text="Cancel Orders", bg="#ff9800", fg="#000",
                  font=("Segoe UI", 9), command=self._cancel_all,
                  relief=tk.FLAT).pack(side=tk.LEFT, padx=(0, 5))

        tk.Button(btn_frame, text="Reset Stats", bg=MUTED, fg="#fff",
                  font=("Segoe UI", 9), command=self._reset_stats,
                  relief=tk.FLAT).pack(side=tk.RIGHT)

        # Log
        log_frame = ttk.Frame(right, style="Dark.TFrame")
        log_frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(log_frame, text="\U0001f4cb Activity Log", style="Dark.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w")

        self.log_text = scrolledtext.ScrolledText(
            log_frame, height=18, bg="#0d1117", fg="#c9d1d9",
            insertbackground=TEXT_COLOR, font=("Consolas", 9),
            relief=tk.FLAT, wrap=tk.WORD, state=tk.DISABLED
        )
        self.log_text.pack(fill=tk.BOTH, expand=True, pady=(3, 0))

        # Configure log tags
        self.log_text.tag_configure("buy", foreground=GREEN)
        self.log_text.tag_configure("sell", foreground="#ff9800")
        self.log_text.tag_configure("error", foreground=RED)
        self.log_text.tag_configure("info", foreground=TEXT_COLOR)
        self.log_text.tag_configure("summary", foreground=GOLD)
        self.log_text.tag_configure("save", foreground="#64b5f6")

        # Bottom status bar
        status_bar = ttk.Frame(self.root, style="Dark.TFrame")
        status_bar.pack(fill=tk.X, padx=10, pady=(5, 10))
        self.bottom_status = ttk.Label(status_bar, text="Ready", style="Dark.TLabel",
                                       foreground=MUTED, font=("Segoe UI", 8))
        self.bottom_status.pack(side=tk.LEFT)

    def _card_label(self, text):
        lbl = ttk.Label(self.root, text=text, style="Card.TLabel",
                        font=("Segoe UI", 10, "bold"))
        return lbl

    def _append_log(self, msg, tag="info"):
        """Thread-safe log append."""
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}\n"

        # Determine tag from content
        if "SELL" in msg and ("Placing" in msg or "Filled" in msg):
            tag = "sell"
        elif "BUY" in msg or "Filled" in msg or "bought" in msg.lower():
            tag = "buy"
        elif "error" in msg.lower() or "FAILED" in msg:
            tag = "error"
        elif "Summary" in msg:
            tag = "summary"
        elif "saved" in msg.lower() or "Settings" in msg:
            tag = "save"

        def _insert():
            self.log_text.configure(state=tk.NORMAL)
            self.log_text.insert(tk.END, line, tag)
            self.log_text.see(tk.END)
            self.log_text.configure(state=tk.DISABLED)

        if threading.current_thread() is threading.main_thread():
            _insert()
        else:
            self.root.after(0, _insert)

    def _apply_settings(self):
        """Read GUI settings into bot."""
        try:
            # Buy settings
            self.bot.buy_interval = max(10, int(self.interval_entry.get()))
            self.bot.order_usdt = max(0.01, float(self.order_size_entry.get()))
            self.bot.budget_usdt = max(1, float(self.budget_entry.get()))
            self.bot.max_price = float(self.max_price_entry.get())
            self.bot.buy_mode = self.mode_var.get()
            self.bot.price_bump_pct = max(0, float(self.bump_entry.get()))
            self.bot.buy_layers = max(1, int(self.layers_entry.get()))
            self.bot.buy_layer_step_pct = max(0, float(self.layer_step_entry.get()))

            # Sell settings
            self.bot.sell_enabled = self.sell_enabled_var.get()
            self.bot.sell_interval = max(30, int(self.sell_interval_entry.get()))
            self.bot.sell_order_usdt = max(0.01, float(self.sell_order_entry.get()))
            self.bot.min_sell_price = float(self.min_sell_price_entry.get())
            self.bot.sell_spread_pct = max(0.1, float(self.sell_spread_entry.get()))
            self.bot.min_eth_reserve = max(
                Decimal("0"),
                Decimal(self.reserve_entry.get())
            )
        except ValueError as e:
            messagebox.showerror("Settings Error", f"Invalid setting value: {e}")
            return False
        return True

    def _save_settings(self):
        """Save current GUI settings to nonkyc_settings.json."""
        if not self._apply_settings():
            return
        self.bot.save_settings()

    def _start_bot(self):
        if self.bot.running:
            return
        if not self._apply_settings():
            return
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self.status_label.configure(text="\u25cf RUNNING", foreground=GREEN)
        self.bot.start()

    def _stop_bot(self):
        self.bot.stop()
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        self.status_label.configure(text="\u25cf STOPPED", foreground=RED)

    def _manual_refresh(self):
        """Manual refresh in background thread."""
        def _do():
            self._append_log("Refreshing market data...")
            self.bot.fetch_market_data()
        threading.Thread(target=_do, daemon=True).start()

    def _cancel_all(self):
        if not messagebox.askyesno("Confirm", "Cancel ALL open ETH/USDT orders?"):
            return
        def _do():
            try:
                result = self.api.cancel_all_orders(SYMBOL, "all")
                self._append_log(f"Cancel all orders: {result}")
            except Exception as e:
                self._append_log(f"Cancel error: {e}")
        threading.Thread(target=_do, daemon=True).start()

    def _reset_stats(self):
        if not messagebox.askyesno("Confirm", "Reset all cumulative bot stats?"):
            return
        self.bot.reset_stats()

    def _update_display(self):
        """Periodically update GUI with bot state (runs on main thread)."""
        if self.bot:
            # Market data
            if self.bot.last_price > 0:
                self.price_var.set(f"{self.bot.last_price}")
            self.bid_var.set(f"{self.bot.best_bid}")
            self.ask_var.set(f"{self.bot.best_ask}")
            if self.bot.best_ask > 0 and self.bot.best_bid > 0:
                spread = self.bot.best_ask - self.bot.best_bid
                spread_pct = (spread / self.bot.best_ask * 100).quantize(Decimal("0.01"))
                self.spread_var.set(f"{spread} ({spread_pct}%)")
            self.vol_var.set(f"{self.bot.volume_24h} ETH")
            self.change_var.set(str(self.bot.change_pct))

            # Balances
            self.usdt_bal_var.set(f"{self.bot.usdt_balance}")
            self.eth_bal_var.set(f"{self.bot.eth_balance}")

            # Buy stats
            self.orders_var.set(str(self.bot.total_orders))
            self.fills_var.set(str(self.bot.total_fills))
            self.spent_var.set(f"{self.bot.total_usdt_spent:.4f}")
            self.bought_var.set(f"{self.bot.total_eth_bought:.0f}")

            if self.bot.total_eth_bought > 0:
                avg = self.bot.total_usdt_spent / self.bot.total_eth_bought
                self.avg_var.set(f"{avg:.10f}")
            else:
                self.avg_var.set("--")

            remaining = Decimal(str(self.bot.budget_usdt)) - self.bot.total_usdt_spent
            self.budget_remain_var.set(f"{remaining:.4f} USDT")

            # Sell stats
            self.sell_orders_var.set(str(self.bot.total_sell_orders))
            self.sell_fills_var.set(str(self.bot.total_sell_fills))
            self.sell_received_var.set(f"{self.bot.total_usdt_received:.4f}")
            self.sell_sold_var.set(f"{self.bot.total_eth_sold:.0f}")

            # Status check
            if self.bot.running:
                self.status_label.configure(text="\u25cf RUNNING", foreground=GREEN)
                self.start_btn.configure(state=tk.DISABLED)
                self.stop_btn.configure(state=tk.NORMAL)
            else:
                self.status_label.configure(text="\u25cf STOPPED", foreground=RED)
                self.start_btn.configure(state=tk.NORMAL)
                self.stop_btn.configure(state=tk.DISABLED)

            # Bottom status
            sell_tag = " | SELL: ON" if self.bot.sell_enabled else ""
            self.bottom_status.configure(
                text=f"Last update: {datetime.now().strftime('%H:%M:%S')} | "
                     f"Price: {self.bot.last_price} | "
                     f"Buy Orders: {self.bot.total_orders} | "
                     f"Sell Orders: {self.bot.total_sell_orders}{sell_tag}")

        # Schedule next update
        self.root.after(2000, self._update_display)


# ---------------------------------------------------------------------------
# Crash log helper
# ---------------------------------------------------------------------------

def _write_crash_log(msg: str):
    """Write a crash report next to the exe/script for debugging."""
    try:
        crash_path = os.path.join(_APP_DIR, "eth_trader_crash.log")
        with open(crash_path, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat()} — {msg}\n")
    except Exception:
        pass  # if we can't write the crash log, nothing we can do


def _show_error_window(title: str, message: str):
    """Show a standalone Tk error window that works in frozen / --windowed mode."""
    err = tk.Tk()
    err.title(title)
    err.configure(bg="#1e1e2e")
    err.geometry("560x260")
    err.resizable(False, False)
    tk.Label(err, text=title, fg="#ff5252", bg="#1e1e2e",
             font=("Segoe UI", 13, "bold")).pack(pady=(14, 4))
    txt = tk.Text(err, wrap="word", bg="#2a2a3c", fg="#eaeaea",
                  font=("Consolas", 10), relief="flat", height=8)
    txt.pack(padx=14, pady=6, fill="both", expand=True)
    txt.insert("1.0", message)
    txt.configure(state="disabled")
    tk.Button(err, text="OK", width=10, command=err.destroy,
              bg="#3a5a8c", fg="#eaeaea", font=("Segoe UI", 10, "bold")).pack(pady=(0, 10))
    err.mainloop()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    root = tk.Tk()
    app = TradingBotGUI(root)

    # Initial market data fetch in background
    def _initial_fetch():
        try:
            app.bot.fetch_market_info()
            app.bot.fetch_market_data()
            app._append_log(f"Market loaded: {SYMBOL} | "
                            f"Price: {app.bot.last_price} | "
                            f"Bid: {app.bot.best_bid} | Ask: {app.bot.best_ask}")
        except Exception as e:
            app._append_log(f"Initial fetch error: {e}")

    threading.Thread(target=_initial_fetch, daemon=True).start()

    root.mainloop()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        import traceback
        tb = traceback.format_exc()
        _write_crash_log(tb)
        try:
            _show_error_window("ETH Trader — Fatal Error", tb)
        except Exception:
            pass
        sys.exit(1)
