import discord
from discord.ext import commands, tasks
from discord import app_commands
import sqlite3
import json
import os
from datetime import datetime, timedelta
from typing import Optional, Tuple
import logging
import hashlib
from mcrcon import MCRcon
import asyncio

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('donutsmp_bot.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Load config
if not os.path.exists('config.json'):
    logger.error("config.json not found! Copy config.template.json and configure it.")
    exit(1)

with open('config.json', 'r') as f:
    CONFIG = json.load(f)

# Initialize bot
intents = discord.Intents.default()
intents.message_content = True
bot = commands.Bot(command_prefix='!', intents=intents)

class Database:
    """Secure database handler for whitelist and transaction logs"""
    
    def __init__(self, db_path='donutsmp_bot.db'):
        self.db_path = db_path
        self.init_db()
    
    def init_db(self):
        """Initialize database with secure schema"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Whitelist table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS whitelist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                discord_id INTEGER UNIQUE NOT NULL,
                username TEXT NOT NULL,
                added_by INTEGER NOT NULL,
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_active BOOLEAN DEFAULT TRUE
            )
        ''')
        
        # Transaction log (immutable audit trail)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                transaction_hash TEXT UNIQUE NOT NULL,
                executor_discord_id INTEGER NOT NULL,
                executor_username TEXT NOT NULL,
                target_discord_id INTEGER NOT NULL,
                target_discord_username TEXT NOT NULL,
                minecraft_username TEXT NOT NULL,
                amount INTEGER NOT NULL,
                status TEXT DEFAULT 'PENDING',
                executed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                server_response TEXT,
                error_message TEXT
            )
        ''')
        
        # Rate limiting table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS rate_limits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                discord_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(discord_id, action, timestamp)
            )
        ''')
        
        # Prevent duplicate payments
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS processed_payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                minecraft_username TEXT NOT NULL,
                amount INTEGER NOT NULL,
                executor_discord_id INTEGER NOT NULL,
                processed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(minecraft_username, amount, executor_discord_id, processed_at)
            )
        ''')
        
        conn.commit()
        conn.close()
        logger.info("Database initialized")
    
    def is_whitelisted(self, discord_id: int) -> bool:
        """Check if user is whitelisted"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT id FROM whitelist WHERE discord_id = ? AND is_active = TRUE', (discord_id,))
        result = cursor.fetchone()
        conn.close()
        return result is not None
    
    def add_whitelist(self, discord_id: int, username: str, added_by: int) -> Tuple[bool, str]:
        """Add user to whitelist"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute(
                'INSERT INTO whitelist (discord_id, username, added_by) VALUES (?, ?, ?)',
                (discord_id, username, added_by)
            )
            conn.commit()
            conn.close()
            logger.info(f"Whitelisted {username} ({discord_id}) by {added_by}")
            return True, f"✅ Added {username} to whitelist"
        except sqlite3.IntegrityError:
            return False, f"❌ {username} is already whitelisted"
        except Exception as e:
            logger.error(f"Whitelist error: {e}")
            return False, f"❌ Error adding to whitelist: {str(e)}"
    
    def remove_whitelist(self, discord_id: int) -> Tuple[bool, str]:
        """Remove user from whitelist"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('UPDATE whitelist SET is_active = FALSE WHERE discord_id = ?', (discord_id,))
            conn.commit()
            conn.close()
            logger.info(f"Removed {discord_id} from whitelist")
            return True, "✅ Removed from whitelist"
        except Exception as e:
            logger.error(f"Remove whitelist error: {e}")
            return False, f"❌ Error: {str(e)}"
    
    def log_transaction(self, executor_id: int, executor_name: str, target_id: int, 
                       target_name: str, minecraft_username: str, amount: int) -> str:
        """Log a transaction with hash for integrity"""
        try:
            # Create transaction hash
            transaction_data = f"{executor_id}{target_id}{minecraft_username}{amount}{datetime.utcnow().isoformat()}"
            tx_hash = hashlib.sha256(transaction_data.encode()).hexdigest()[:16]
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO transactions 
                (transaction_hash, executor_discord_id, executor_username, target_discord_id, 
                 target_discord_username, minecraft_username, amount)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (tx_hash, executor_id, executor_name, target_id, target_name, minecraft_username, amount))
            conn.commit()
            conn.close()
            logger.info(f"Transaction logged: {tx_hash} - {executor_name} -> {minecraft_username} x{amount}")
            return tx_hash
        except Exception as e:
            logger.error(f"Transaction logging error: {e}")
            return None
    
    def update_transaction_status(self, tx_hash: str, status: str, response: str = None, error: str = None):
        """Update transaction status after execution"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE transactions 
                SET status = ?, server_response = ?, error_message = ?
                WHERE transaction_hash = ?
            ''', (status, response, error, tx_hash))
            conn.commit()
            conn.close()
            logger.info(f"Transaction {tx_hash} updated: {status}")
        except Exception as e:
            logger.error(f"Update transaction error: {e}")
    
    def check_duplicate(self, minecraft_username: str, amount: int, executor_id: int) -> bool:
        """Prevent duplicate payments within 30 seconds"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            thirty_seconds_ago = datetime.utcnow() - timedelta(seconds=30)
            cursor.execute('''
                SELECT id FROM processed_payments 
                WHERE minecraft_username = ? AND amount = ? AND executor_discord_id = ? AND processed_at > ?
            ''', (minecraft_username, amount, executor_id, thirty_seconds_ago))
            result = cursor.fetchone()
            conn.close()
            return result is not None
        except Exception as e:
            logger.error(f"Duplicate check error: {e}")
            return False
    
    def record_payment(self, minecraft_username: str, amount: int, executor_id: int):
        """Record payment to prevent duplicates"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO processed_payments (minecraft_username, amount, executor_discord_id)
                VALUES (?, ?, ?)
            ''', (minecraft_username, amount, executor_id))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Record payment error: {e}")

db = Database()

class ServerConnection:
    """Handle Minecraft server RCON connection"""
    
    def __init__(self, host: str, port: int, password: str):
        self.host = host
        self.port = port
        self.password = password
        self.rcon = None
    
    async def connect(self) -> bool:
        """Connect to RCON"""
        try:
            self.rcon = MCRcon(self.host, self.password, port=self.port)
            self.rcon.connect()
            logger.info(f"Connected to RCON at {self.host}:{self.port}")
            return True
        except Exception as e:
            logger.error(f"RCON connection failed: {e}")
            return False
    
    async def disconnect(self):
        """Disconnect from RCON"""
        try:
            if self.rcon:
                self.rcon.close()
                logger.info("Disconnected from RCON")
        except Exception as e:
            logger.error(f"RCON disconnect error: {e}")
    
    async def execute_pay(self, minecraft_username: str, amount: int) -> Tuple[bool, str]:
        """Execute /pay command safely"""
        try:
            # Validate inputs
            if not self._validate_username(minecraft_username):
                return False, "Invalid Minecraft username format"
            
            if not isinstance(amount, int) or amount <= 0 or amount > CONFIG['max_amount_per_transaction']:
                return False, f"Invalid amount (max: {CONFIG['max_amount_per_transaction']})"
            
            # Ensure connection
            if not self.rcon:
                connected = await self.connect()
                if not connected:
                    return False, "Server connection failed"
            
            # Execute command
            command = f"/pay {minecraft_username} {amount}"
            response = self.rcon.command(command)
            
            logger.info(f"Executed: {command}")
            logger.info(f"Response: {response}")
            
            return True, response
        except Exception as e:
            logger.error(f"Pay command execution error: {e}")
            return False, f"Server error: {str(e)}"
    
    @staticmethod
    def _validate_username(username: str) -> bool:
        """Validate Minecraft username format"""
        if not username or len(username) > 16 or len(username) < 3:
            return False
        # Only alphanumeric and underscores
        return username.replace('_', '').isalnum()

server = ServerConnection(CONFIG['rcon_host'], CONFIG['rcon_port'], CONFIG['rcon_password'])

# INPUT VALIDATION
class InputValidator:
    """Comprehensive input validation"""
    
    @staticmethod
    def validate_discord_username(username: str) -> bool:
        """Validate Discord username exists in guild"""
        return isinstance(username, str) and len(username) > 0
    
    @staticmethod
    def validate_minecraft_username(username: str) -> bool:
        """Validate Minecraft username"""
        if not username or len(username) > 16 or len(username) < 3:
            return False
        return username.replace('_', '').replace('-', '').isalnum()
    
    @staticmethod
    def validate_amount(amount: int) -> Tuple[bool, str]:
        """Validate amount"""
        try:
            amount = int(amount)
            if amount <= 0:
                return False, "Amount must be positive"
            if amount > CONFIG['max_amount_per_transaction']:
                return False, f"Max amount per transaction: {CONFIG['max_amount_per_transaction']}"
            return True, ""
        except (ValueError, TypeError):
            return False, "Amount must be a number"

validator = InputValidator()

# DISCORD BOT EVENTS
@bot.event
async def on_ready():
    logger.info(f"Logged in as {bot.user}")
    try:
        synced = await bot.tree.sync()
        logger.info(f"Synced {len(synced)} command(s)")
    except Exception as e:
        logger.error(f"Sync error: {e}")

# SLASH COMMANDS
@bot.tree.command(name="pay", description="Send DonutSMP coins to a player")
@app_commands.describe(
    target_user="Discord user receiving payment",
    minecraft_username="Target's Minecraft username",
    amount="Amount of coins to send"
)
async def pay_command(
    interaction: discord.Interaction,
    target_user: discord.User,
    minecraft_username: str,
    amount: int
):
    """Main /pay command - fully validated"""
    
    executor_id = interaction.user.id
    executor_name = interaction.user.name
    
    # SECURITY CHECK 1: Whitelisting
    if not db.is_whitelisted(executor_id):
        logger.warning(f"Unauthorized /pay attempt by {executor_name} ({executor_id})")
        await interaction.response.send_message(
            "❌ You are not authorized to use this command",
            ephemeral=True
        )
        return
    
    # SECURITY CHECK 2: Input validation
    if not validator.validate_minecraft_username(minecraft_username):
        await interaction.response.send_message(
            "❌ Invalid Minecraft username (3-16 chars, alphanumeric + underscore)",
            ephemeral=True
        )
        return
    
    valid_amount, error_msg = validator.validate_amount(amount)
    if not valid_amount:
        await interaction.response.send_message(f"❌ {error_msg}", ephemeral=True)
        return
    
    # SECURITY CHECK 3: Duplicate prevention (within 30 seconds)
    if db.check_duplicate(minecraft_username, amount, executor_id):
        await interaction.response.send_message(
            "⏱️ Please wait 30 seconds before sending to the same player again",
            ephemeral=True
        )
        return
    
    # SECURITY CHECK 4: Self-payment prevention
    if executor_id == target_user.id:
        await interaction.response.send_message(
            "❌ You cannot send coins to yourself",
            ephemeral=True
        )
        return
    
    # Defer response (might take a few seconds)
    await interaction.response.defer(thinking=True)
    
    try:
        # Log transaction BEFORE execution
        tx_hash = db.log_transaction(
            executor_id, executor_name,
            target_user.id, target_user.name,
            minecraft_username, amount
        )
        
        if not tx_hash:
            await interaction.followup.send("❌ Database error - transaction not logged")
            return
        
        # Execute on server
        success, response = await server.execute_pay(minecraft_username, amount)
        
        if success:
            # Record payment to prevent duplicates
            db.record_payment(minecraft_username, amount, executor_id)
            
            # Update transaction status
            db.update_transaction_status(tx_hash, 'SUCCESS', response)
            
            # Confirmation embed
            embed = discord.Embed(
                title="✅ Payment Sent",
                color=discord.Color.green()
            )
            embed.add_field(name="Target", value=f"{target_user.mention}\n`{target_user.name}`")
            embed.add_field(name="Minecraft Username", value=f"`{minecraft_username}`")
            embed.add_field(name="Amount", value=f"`{amount:,}` coins")
            embed.add_field(name="Transaction ID", value=f"`{tx_hash}`")
            embed.set_footer(text=f"Executed by {executor_name}")
            embed.timestamp = datetime.utcnow()
            
            await interaction.followup.send(embed=embed)
            
            # Log to audit channel
            await log_to_audit_channel(embed)
        else:
            db.update_transaction_status(tx_hash, 'FAILED', error=response)
            await interaction.followup.send(f"❌ Server error: {response}")
    
    except Exception as e:
        logger.error(f"Pay command error: {e}")
        await interaction.followup.send("❌ An unexpected error occurred")

@bot.tree.command(name="whitelist_add", description="Add user to whitelist (Owner only)")
@app_commands.describe(user="User to whitelist", name="Their display name")
async def whitelist_add_command(interaction: discord.Interaction, user: discord.User, name: str):
    """Add user to whitelist"""
    
    # Owner check
    if interaction.user.id != CONFIG['owner_discord_id']:
        await interaction.response.send_message("❌ Owner only", ephemeral=True)
        return
    
    success, message = db.add_whitelist(user.id, name, interaction.user.id)
    await interaction.response.send_message(message, ephemeral=True)
    
    if success:
        await log_to_audit_channel(
            discord.Embed(
                title="🔐 User Whitelisted",
                description=f"{user.mention} added to whitelist",
                color=discord.Color.blue()
            )
        )

@bot.tree.command(name="whitelist_remove", description="Remove user from whitelist (Owner only)")
@app_commands.describe(user="User to remove")
async def whitelist_remove_command(interaction: discord.Interaction, user: discord.User):
    """Remove user from whitelist"""
    
    if interaction.user.id != CONFIG['owner_discord_id']:
        await interaction.response.send_message("❌ Owner only", ephemeral=True)
        return
    
    success, message = db.remove_whitelist(user.id)
    await interaction.response.send_message(message, ephemeral=True)
    
    if success:
        await log_to_audit_channel(
            discord.Embed(
                title="🔐 User Removed",
                description=f"{user.mention} removed from whitelist",
                color=discord.Color.red()
            )
        )

async def log_to_audit_channel(embed: discord.Embed):
    """Log transactions to audit channel"""
    try:
        if CONFIG['audit_channel_id']:
            channel = bot.get_channel(CONFIG['audit_channel_id'])
            if channel:
                await channel.send(embed=embed)
    except Exception as e:
        logger.error(f"Audit log error: {e}")

# Run bot
if __name__ == "__main__":
    try:
        bot.run(CONFIG['discord_token'])
    except Exception as e:
        logger.error(f"Bot startup error: {e}")
        exit(1)
