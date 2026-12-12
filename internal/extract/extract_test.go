package extract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Breaktroughf1/dpdpward/internal/classify"
	"github.com/Breaktroughf1/dpdpward/internal/model"
)

func fields(s model.Store) string {
	var n []string
	for _, f := range s.Fields {
		n = append(n, f.Name)
	}
	return strings.Join(n, ",")
}

func one(t *testing.T, got []model.Store, name, wantFields string) {
	t.Helper()
	for _, s := range got {
		if s.Name == name {
			if f := fields(s); f != wantFields {
				t.Errorf("%s fields = %s, want %s", name, f, wantFields)
			}
			return
		}
	}
	t.Errorf("store %s not found in %+v", name, got)
}

func TestSQL(t *testing.T) {
	src := `-- users
CREATE TABLE IF NOT EXISTS public."customers" (
  id BIGSERIAL PRIMARY KEY,
  full_name VARCHAR(200) NOT NULL,
  email TEXT UNIQUE, phone_number varchar(15),
  aadhaar_number CHAR(12),
  dob DATE,
  CONSTRAINT customers_email_key UNIQUE (email),
  FOREIGN KEY (id) REFERENCES x(id)
);
create table orders (id int, amount numeric(10,2));
ALTER TABLE customers ADD COLUMN pan_number varchar(10);
`
	got := SQL([]byte(src))
	one(t, got, "customers", "id,full_name,email,phone_number,aadhaar_number,dob,pan_number")
	one(t, got, "orders", "id,amount")
}

func TestPrisma(t *testing.T) {
	src := `model User {
  id        Int      @id @default(autoincrement())
  email     String   @unique
  upiId     String?
  posts     Post[]
  // comment
  @@map("users")
}
`
	got := Prisma([]byte(src))
	one(t, got, "users", "id,email,upiId,posts")
}

func TestPythonDjangoAndSQLAlchemy(t *testing.T) {
	src := `from django.db import models

class Patient(models.Model):
    name = models.CharField(max_length=100)
    abha_number = models.CharField(max_length=17)
    blood_group = models.CharField(max_length=3)

    class Meta:
        db_table = "patients"

class Helper:
    x = 1

class Account(Base):
    __tablename__ = "accounts"
    id = Column(Integer, primary_key=True)
    pan: Mapped[str] = mapped_column(String(10))
`
	got := Python([]byte(src))
	one(t, got, "patients", "name,abha_number,blood_group")
	one(t, got, "accounts", "id,pan")
	if len(got) != 2 {
		t.Errorf("non-model class must be ignored: %+v", got)
	}
}

func TestPeewee(t *testing.T) {
	src := `import peewee

db = peewee.SqliteDatabase("app.db")


class Person(peewee.Model):
    full_name = peewee.CharField(max_length=100)
    email = peewee.TextField()
    aadhaar_number = peewee.CharField(max_length=12)
    pan_number = peewee.CharField(max_length=10)
    dob = peewee.DateField()

    class Meta:
        database = db
        db_table = "people"


class Helper:
    x = 1

class Employee(Model):
    employee_id = peewee.CharField(primary_key=True)
    upi_id = peewee.CharField()
`
	got := Peewee([]byte(src))
	one(t, got, "people", "full_name,email,aadhaar_number,pan_number,dob")
	one(t, got, "Employee", "employee_id,upi_id")
	if len(got) != 2 {
		t.Errorf("expected exactly two stores, got %+v", got)
	}
}

func TestBareModelPreservedForSQLAlchemyAndDjango(t *testing.T) {
	combined := parserFor("models.py")
	// SQLAlchemy: a bare Model base with Column fields must not be claimed
	// (and dropped) by the Peewee extractor.
	sa := "from app.db import Model\n\nclass Person(Model):\n    email = Column(String)\n    name = Column(String)\n"
	one(t, Python([]byte(sa)), "Person", "email,name")
	if got := Peewee([]byte(sa)); len(got) != 0 {
		t.Errorf("SQLAlchemy bare-Model class must not yield a peewee store: %+v", got)
	}
	if got := combined([]byte(sa)); len(got) != 1 || got[0].Kind == "peewee-model" {
		t.Errorf("combined scan must preserve the SQLAlchemy store exactly once: %+v", got)
	}
	// Django: a bare Model base imported from Django, with qualified
	// django fields, must likewise stay with the Python extractor.
	dj := "from django.db import models\nfrom django.db.models import Model\n\nclass Patient(Model):\n    name = models.CharField(max_length=100)\n    email = models.CharField(max_length=200)\n\n    class Meta:\n        db_table = \"patients\"\n"
	one(t, Python([]byte(dj)), "patients", "name,email")
	if got := Peewee([]byte(dj)); len(got) != 0 {
		t.Errorf("Django bare-Model class must not yield a peewee store: %+v", got)
	}
	if got := combined([]byte(dj)); len(got) != 1 || got[0].Kind == "peewee-model" {
		t.Errorf("combined scan must preserve the Django store exactly once: %+v", got)
	}
}

func TestPeeweeTableNameAndLocalBaseSubclass(t *testing.T) {
	src := `import peewee

db = peewee.SqliteDatabase("app.db")


class BaseModel(peewee.Model):
    class Meta:
        database = db


class Person(BaseModel):
    email = peewee.TextField()
    full_name = peewee.CharField()

    class Meta:
        table_name = "people"


class Legacy(BaseModel):
    code = peewee.CharField()

    class Meta:
        db_table = "legacy"


class Bare(BaseModel):
    nickname = TextField()


class Direct(peewee.Model):
    email = peewee.TextField()

    class Meta:
        table_name = "directs"
`
	got := Peewee([]byte(src))
	one(t, got, "people", "email,full_name")
	one(t, got, "legacy", "code")
	one(t, got, "Bare", "nickname")
	one(t, got, "directs", "email")
	if len(got) != 4 {
		t.Errorf("fieldless BaseModel must not emit and subclasses must emit once each: %+v", got)
	}
	// The Python extractor must apply the same classification, or a bare
	// TextField() subclass would be double-reported as a Django model.
	if got := Python([]byte(src)); len(got) != 0 {
		t.Errorf("peewee subclasses must be excluded from Python: %+v", got)
	}
	if got := parserFor("models.py")([]byte(src)); len(got) != 4 {
		t.Errorf("combined scan must not duplicate peewee stores: %+v", got)
	}
	// A bare-Model Peewee base imported from peewee is tracked too.
	src2 := "from peewee import Model\n\n\nclass BaseModel(Model):\n    class Meta:\n        database = db\n\n\nclass Person(BaseModel):\n    email = peewee.TextField()\n"
	one(t, Peewee([]byte(src2)), "Person", "email")
	// And a subclass of an unclassified bare-Model base is recognised from
	// its qualified peewee fields.
	src3 := "class BaseModel(Model):\n    pass\n\n\nclass Person(BaseModel):\n    email = peewee.TextField()\n"
	one(t, Peewee([]byte(src3)), "Person", "email")
	if got := Python([]byte(src3)); len(got) != 0 {
		t.Errorf("peewee subclass must be excluded from Python: %+v", got)
	}
}

func TestPeeweeIgnoresMethodLocals(t *testing.T) {
	src := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()

    class Meta:
        table_name = "people"

    def export(self):
        password = peewee.TextField()
        table_name = "export"
        return password
`
	got := Peewee([]byte(src))
	one(t, got, "people", "email")
	if len(got) != 1 {
		t.Errorf("method-local assignments must not add fields or rename the store: %+v", got)
	}
}

func TestPeeweeCommentIndentation(t *testing.T) {
	// An over-indented comment must not set the class body indentation, or
	// the real fields look like nested statements and the model is dropped.
	src := `import peewee

class Person(peewee.Model):
        # Contact fields
    email = peewee.TextField()
    class Meta:
            # physical name
        table_name = "people"
`
	got := Peewee([]byte(src))
	one(t, got, "people", "email")
	if len(got) != 1 || got[0].Model != "Person" {
		t.Errorf("comment-only lines must not change scope tracking: %+v", got)
	}
}

func TestPeeweeMetaReadsOnlyMetaBody(t *testing.T) {
	// A method inside Meta must not rename the store.
	src := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()

    class Meta:
        database = db

        def helper(self):
            table_name = "wrong"
`
	got := Peewee([]byte(src))
	one(t, got, "Person", "email")
	if len(got) != 1 || got[0].Model != "" {
		t.Errorf("nested Meta scope must not rename the store: %+v", got)
	}
}

func TestPeeweeTableOverrideKeepsModelContext(t *testing.T) {
	src := "import peewee\n\nclass Customer(peewee.Model):\n    name = peewee.CharField()\n\n    class Meta:\n        table_name = \"tbl_c7\"\n"
	got := Peewee([]byte(src))
	one(t, got, "tbl_c7", "name")
	if len(got) != 1 || got[0].Model != "Customer" || got[0].Context() != "Customer" {
		t.Fatalf("table override must preserve the model context: %+v", got)
	}
	if e := classify.Field(got[0], got[0].Fields[0]); e == nil || e.Store != "tbl_c7" {
		t.Errorf("a bare name on a Customer model must still classify as personal data: %+v", e)
	}
	// The reverse case: a neutral class name over a person-like physical
	// table keeps the table-name evidence for classification.
	rev := "import peewee\n\nclass Record(peewee.Model):\n    name = peewee.CharField()\n\n    class Meta:\n        db_table = \"customers\"\n"
	gotRev := Peewee([]byte(rev))
	one(t, gotRev, "customers", "name")
	if len(gotRev) != 1 || gotRev[0].Context() != "Record" {
		t.Fatalf("neutral class name must keep the model context: %+v", gotRev)
	}
	if e := classify.Field(gotRev[0], gotRev[0].Fields[0]); e == nil || e.Category != "identity.name" {
		t.Errorf("a bare name on a customers table must still classify as personal data: %+v", e)
	}
}

func TestPeeweeClassScopeConditionalFields(t *testing.T) {
	// Assignments in class-scope blocks (if/try/for) bind attributes on the
	// model, while method and nested-class locals do not.
	src := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()
    if True:
        nickname = peewee.CharField()

    def export(self):
        password = peewee.TextField()

    class Inner:
        secret = peewee.TextField()
`
	got := Peewee([]byte(src))
	one(t, got, "Person", "email,nickname")
	if len(got) != 1 {
		t.Errorf("class-scope blocks must not open a local scope: %+v", got)
	}
}

func TestPeeweeMultilineMethodHeaderStaysLocal(t *testing.T) {
	// A closing `):` may dedent to the def line; the method body that
	// follows is still a local scope, and class fields after it count.
	src := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()

    def export(
        self,
    ):
        password = peewee.TextField()

    async def fetch(
        self,
    ):
        secret = peewee.TextField()

    nickname = peewee.CharField()

    class Meta:
        table_name = "people"
`
	got := Peewee([]byte(src))
	one(t, got, "people", "email,nickname")
	if len(got) != 1 {
		t.Errorf("multiline method headers must not leak locals: %+v", got)
	}

	// The same applies inside a class-level conditional, and a nested
	// class with a multiline header is a local scope too.
	src2 := `import peewee

class Person(peewee.Model):
    if True:
        email = peewee.TextField()

        def helper(
            self,
        ):
            password = peewee.TextField()

        nickname = peewee.CharField()

        class Inner(
        ):
            secret = peewee.TextField()

        bio = peewee.TextField()
`
	got = Peewee([]byte(src2))
	one(t, got, "Person", "email,nickname,bio")
	if len(got) != 1 {
		t.Errorf("multiline headers in conditionals must not leak locals: %+v", got)
	}
}

func TestPeeweeMetaInsideClassConditional(t *testing.T) {
	// Meta in a class-level control-flow block renames the store, just
	// like a direct Meta; Meta inside a method or nested class does not.
	src := `import peewee

class Person(peewee.Model):
    if True:
        email = peewee.TextField()
        class Meta:
            table_name = "people"
    bio = peewee.TextField()
`
	got := Peewee([]byte(src))
	one(t, got, "people", "email,bio")
	if len(got) != 1 || got[0].Model != "Person" {
		t.Fatalf("conditional Meta must rename the store and keep the model: %+v", got)
	}

	neg := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()
    if True:
        def helper(self):
            class Meta:
                table_name = "wrong"
        nickname = peewee.CharField()
        class Inner:
            class Meta:
                table_name = "innerwrong"
            secret = peewee.TextField()
        bio = peewee.TextField()
`
	got = Peewee([]byte(neg))
	one(t, got, "Person", "email,nickname,bio")
	if len(got) != 1 {
		t.Errorf("Meta inside methods/nested classes must not rename the store: %+v", got)
	}

	// A multiline method inside Meta must not rename the store either,
	// while a direct Meta assignment after it still does.
	meta := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()

    class Meta:
        def helper(
            self,
        ):
            table_name = "wrong"
        table_name = "people"
`
	got = Peewee([]byte(meta))
	one(t, got, "people", "email")
	if len(got) != 1 {
		t.Errorf("multiline method inside Meta must not rename the store: %+v", got)
	}
}

func TestPeeweeHeaderContinuationVariants(t *testing.T) {
	// Backslash continuations, comments/brackets inside strings, a
	// nested multiline function and a header closing at column zero all
	// stay inside the enclosing local scope until the header completes.
	src := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()

    def export(self, \
               note=")"):
        password = peewee.TextField()

    def plain(  # comment (
        self,
    ):
        secret = peewee.TextField()

    def outer(self):
        def inner(
            x,
        ):
            nested = peewee.TextField()
        also_local = peewee.TextField()

    def at_zero(
self,
):
        zero_local = peewee.TextField()

    nickname = peewee.CharField()
`
	got := Peewee([]byte(src))
	one(t, got, "Person", "email,nickname")
	if len(got) != 1 {
		t.Errorf("header continuation variants must not leak locals: %+v", got)
	}

	// Meta nested through more than one class-level block still renames.
	src2 := `import peewee

class Person(peewee.Model):
    email = peewee.TextField()
    try:
        if True:
            nickname = peewee.CharField()
            class Meta:
                table_name = "people"
    except Exception:
        bio = peewee.TextField()
`
	got = Peewee([]byte(src2))
	one(t, got, "people", "email,nickname,bio")
	if len(got) != 1 {
		t.Errorf("Meta in nested class-level blocks must rename the store: %+v", got)
	}
}

func TestDjangoWildcardImportStaysWithPython(t *testing.T) {
	src := "from django.db.models import *\n\nclass Patient(Model):\n    email = CharField(max_length=100)\n    patient = ForeignKey('self', on_delete=CASCADE)\n\n    class Meta:\n        db_table = \"patients\"\n"
	one(t, Python([]byte(src)), "patients", "email,patient")
	if got := Peewee([]byte(src)); len(got) != 0 {
		t.Errorf("Django wildcard import must not be claimed by Peewee: %+v", got)
	}
	if got := parserFor("models.py")([]byte(src)); len(got) != 1 || got[0].Kind == "peewee-model" {
		t.Errorf("combined scan must preserve the Django store exactly once: %+v", got)
	}
	// Peewee wildcard imports must still be recognised as Peewee.
	pw := "from peewee import *\n\nclass Person(Model):\n    email = TextField()\n"
	one(t, Peewee([]byte(pw)), "Person", "email")
	if got := Python([]byte(pw)); len(got) != 0 {
		t.Errorf("peewee wildcard import must not leak into Python: %+v", got)
	}
}

func TestJSTypeORMAndMongoose(t *testing.T) {
	src := `@Entity("students")
export class Student {
  @PrimaryGeneratedColumn()
  id: number;

  @Column()
  guardianPhone: string;

  helper(): void {}
}

const MemberSchema = new mongoose.Schema({
  email: { type: String, required: true },
  address: {
    line1: String,
  },
  voterId: String,
});
module.exports = mongoose.model("Member", MemberSchema);
`
	got := JS([]byte(src))
	one(t, got, "students", "id,guardianPhone")
	one(t, got, "Member", "email,address,voterId")
}

func TestRails(t *testing.T) {
	src := `ActiveRecord::Schema.define do
  create_table "borrowers", force: :cascade do |t|
    t.string "pan_number"
    t.date "date_of_birth"
    t.timestamps
    t.index ["pan_number"]
  end
end
`
	one(t, Rails([]byte(src)), "borrowers", "pan_number,date_of_birth")
}

func TestJPA(t *testing.T) {
	src := `@Entity
@Table(name = "employees")
public class Employee {
    @Id
    private Long id;
    private String passportNumber;
    private static final long serialVersionUID = 1L;
    public String getPassportNumber() { return passportNumber; }
}
`
	one(t, JPA([]byte(src)), "employees", "id,passportNumber")
}

func TestGo(t *testing.T) {
	src := "package m\n\ntype Customer struct {\n\tID    int    `db:\"id\"`\n\tEmail string `db:\"email_address\"`\n\tTmp   string `db:\"-\"`\n\tIFSC  string `gorm:\"column:ifsc_code\"`\n}\n\nfunc (Customer) TableName() string { return \"customers\" }\n\ntype Plain struct {\n\tA string\n}\n"
	got := Go([]byte(src))
	one(t, got, "customers", "id,email_address,ifsc_code")
	if len(got) != 1 {
		t.Errorf("untagged struct must be ignored: %+v", got)
	}
}

func TestWalk(t *testing.T) {
	dir := t.TempDir()
	write := func(p, s string) {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
		_ = os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644)
	}
	write("db/schema.sql", "CREATE TABLE a (email text);\n")
	write("node_modules/x/schema.sql", "CREATE TABLE b (email text);\n")
	write("legacy/old.sql", "CREATE TABLE c (email text);\n")
	res, err := Walk(dir, []string{"legacy/**"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stores) != 1 || res.Stores[0].Name != "a" || res.Stores[0].File != "db/schema.sql" {
		t.Fatalf("%+v", res.Stores)
	}
}

func TestPeeweeWalkFixtures(t *testing.T) {
	res, err := Walk("testdata/peewee", nil)
	if err != nil {
		t.Fatal(err)
	}
	var peewee []model.Store
	for _, s := range res.Stores {
		if s.Kind == "peewee-model" {
			peewee = append(peewee, s)
		}
	}
	if len(peewee) != 1 {
		t.Fatalf("expected exactly one peewee-model store from the fixtures, got %+v", res.Stores)
	}
	s := peewee[0]
	if s.Name != "people" || s.File != "people.py" || s.Line != 6 {
		t.Fatalf("unexpected peewee store: %+v", s)
	}
	want := "full_name,email,aadhaar_number,pan_number,dob"
	if f := fields(s); f != want {
		t.Errorf("people fields = %s, want %s", f, want)
	}
	// The Django model in the negative fixture must not be claimed by Peewee.
	for _, s := range res.Stores {
		if s.File == "not_peewee.py" && s.Kind == "peewee-model" {
			t.Errorf("not_peewee.py must not yield a peewee-model store: %+v", s)
		}
	}
}

func FuzzParsers(f *testing.F) {
	f.Add([]byte("CREATE TABLE x (a int,\n b text);\nmodel M {\n a String\n}\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, p := range []parser{SQL, Prisma, Python, Peewee, JS, Rails, JPA, Go, Laravel, EFCore} {
			_ = p(b)
		}
	})
}

func TestLaravel(t *testing.T) {
	src := `<?php
return new class extends Migration {
    public function up(): void
    {
        Schema::create('borrowers', function (Blueprint $table) {
            $table->id();
            $table->string('full_name');
            $table->string('pan_number', 10)->nullable();
            $table->date('date_of_birth');
            $table->index('pan_number');
            $table->timestamps();
        });
        Schema::table('users', function (Blueprint $table) {
            $table->string('aadhaar_ref')->nullable();
        });
    }
};
`
	got := Laravel([]byte(src))
	one(t, got, "borrowers", "full_name,pan_number,date_of_birth")
	one(t, got, "users", "aadhaar_ref")
}

func TestSequelizeAndDrizzle(t *testing.T) {
	src := `const Patient = sequelize.define('Patient', {
  name: { type: DataTypes.STRING },
  abhaNumber: DataTypes.STRING,
});

class Lead extends Model {}
Lead.init({
  phone: DataTypes.STRING,
  email: { type: DataTypes.STRING, allowNull: false },
}, { sequelize, tableName: 'leads' });

module.exports = {
  up: async (queryInterface) => {
    await queryInterface.createTable('kyc', {
      pan: { type: Sequelize.STRING },
    });
  },
};

export const customers = pgTable('customers', {
  id: serial('id').primaryKey(),
  mobile: varchar('mobile_number', { length: 15 }),
  upi: text('upi_id'),
});
`
	got := JS([]byte(src))
	one(t, got, "Patient", "name,abhaNumber")
	one(t, got, "leads", "phone,email")
	one(t, got, "kyc", "pan")
	one(t, got, "customers", "id,mobile_number,upi_id")
}

func TestEFCore(t *testing.T) {
	src := `using Microsoft.EntityFrameworkCore;

[Table("customers")]
public class Customer
{
    public int Id { get; set; }
    public required string Email { get; set; }
    public string? PanNumber { get; set; }
}

public class Order
{
    public int Id { get; set; }
    public decimal Amount { get; set; }
}

public class AppDbContext : DbContext
{
    public DbSet<Customer> Customers { get; set; }
    public DbSet<Order> Orders { get; set; }
}
`
	got := efcore([]byte(src), "src/Data/AppDbContext.cs")
	one(t, got, "customers", "Id,Email,PanNumber")
	one(t, got, "Order", "Id,Amount")
	for _, s := range got {
		if s.Name == "AppDbContext" {
			t.Error("the DbContext itself is not an entity")
		}
	}
	plain := efcore([]byte("public class Helper\n{\n    public string Name { get; set; }\n}\n"), "src/Util/Helper.cs")
	if len(plain) != 0 {
		t.Errorf("a plain class outside entity folders must be ignored: %+v", plain)
	}
}
